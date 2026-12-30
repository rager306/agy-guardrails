#!/usr/bin/env node
/**
 * Antigravity `PreToolUse` safety guardrail handler (`agy-guardrails`).
 * Always emits an explicit `decision` (`allow` | `ask` | `force_ask` | `deny`)
 * because Antigravity treats `{}` in `PreToolUse` as a tool denial.
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_GUARD_DECISION_TIMEOUT_MS,
  evaluateGuardrailsGrayZone,
  GRAY_ZONE_ELIGIBLE_RULES,
  resolveGuardrailsDecisionEnabled,
} from "./guard-decision.mjs";
import {
  appendAuditEvent,
  checkDirtyOrLargeShrink,
  installHookWatchdog,
  isProtectedConfigModification,
  isSensitiveTargetPath,
  loadPolicy,
  matchDenyPattern,
  matchDestructiveCommand,
  matchGitHookBypass,
  readBoundedStdinAsync,
  readPluginVersion,
  redactSnippetForAudit,
  resolveAuditLogPath,
  rewriteNoisyCommand,
  scanTextForSecrets,
  touchLastSeen,
} from "./guard-lib.mjs";

const PLUGIN_VERSION = readPluginVersion(import.meta.url);

const FULL_WRITE_TOOLS = new Set(["write_file", "write_to_file"]);
const EDIT_TOOLS = new Set(["edit_file", "replace_file_content", "multi_replace_file_content"]);

function resolveWorkspace(payload) {
  if (Array.isArray(payload?.workspacePaths)) {
    for (const ws of payload.workspacePaths) {
      if (typeof ws === "string" && ws.trim()) return ws.trim();
    }
  }
  return typeof payload?.cwd === "string" ? payload.cwd.trim() : "";
}

function collectWriteText(toolName, args) {
  if (FULL_WRITE_TOOLS.has(toolName)) {
    return String(args?.Content ?? args?.CodeContent ?? "");
  }
  if (toolName === "edit_file") {
    const parts = [];
    if (args?.Replacement != null) parts.push(String(args.Replacement));
    if (args?.ReplacementContent != null) parts.push(String(args.ReplacementContent));
    if (Array.isArray(args?.Edits)) {
      for (const edit of args.Edits) {
        if (edit && typeof edit === "object") {
          const rep = edit.Replacement ?? edit.ReplacementContent;
          if (rep != null) parts.push(String(rep));
        }
      }
    }
    return parts.join("\n");
  }
  if (toolName === "replace_file_content") {
    return String(args?.Replacement ?? args?.ReplacementContent ?? "");
  }
  if (toolName === "multi_replace_file_content" && Array.isArray(args?.ReplacementChunks)) {
    return args.ReplacementChunks.map((c) => String(c?.ReplacementContent ?? "")).join("\n");
  }
  return "";
}

function resolveShortConvId(payload) {
  const raw = String(
    payload?.rootConversationId || payload?.parentConversationId || payload?.conversationId || "",
  ).trim();
  return raw ? raw.slice(0, 8) : "";
}

function recordAudit(
  auditPath,
  { payload, wsRoot, policy, tool, decision, wouldDecision, ruleId, target, decisionGate },
) {
  if (!auditPath) return;
  const ts = new Date().toISOString();
  const event = {
    ts,
    v: PLUGIN_VERSION,
    mode: policy.mode,
    profile: policy.profile,
    tool,
    decision,
    wouldDecision,
    ruleId,
    target: String(target || ""),
    ws: wsRoot ? path.basename(wsRoot) : "",
    convId: resolveShortConvId(payload),
  };
  if (decisionGate && typeof decisionGate === "object") {
    event.decisionGate = decisionGate;
  }
  appendAuditEvent(auditPath, event);
  touchLastSeen(auditPath, { ts, v: PLUGIN_VERSION, mode: policy.mode, profile: policy.profile, tool });
}

function matchesActivePathList(patterns, ruleId, targetAbs, ctx) {
  if (!Array.isArray(patterns) || patterns.length === 0) return false;
  if (ctx.isRuleDisabled(ruleId)) return false;
  return isSensitiveTargetPath(targetAbs, patterns, ctx.wsRoot);
}

function isExemptWriteTarget(policy, wsRoot, targetAbs) {
  if (!targetAbs) return false;
  const exempt = policy.exemptPaths;
  if (!Array.isArray(exempt) || exempt.length === 0) return false;
  return isSensitiveTargetPath(targetAbs, exempt, wsRoot);
}

function shouldFlagSensitiveWrite(ctx, targetAbs) {
  if (!ctx.policy.guardSensitiveFiles || !targetAbs) return false;
  if (ctx.exemptTarget || ctx.isRuleDisabled("sensitive-file")) return false;
  return isSensitiveTargetPath(targetAbs, ctx.policy.sensitiveFilePatterns, ctx.wsRoot);
}

function shouldCheckClobberWrite(ctx, targetAbs, isOverwrite, content) {
  if (!ctx.policy.guardDirtyOverwrite || !isOverwrite) return false;
  if (ctx.exemptTarget || !targetAbs) return false;
  return typeof content === "string";
}

function matchBlockedWritePath(ctx, targetAbs, targetBase) {
  if (!targetAbs) return null;
  if (matchesActivePathList(ctx.policy.denyPaths, "deny-path", targetAbs, ctx)) {
    return {
      ruleId: "deny-path",
      reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked write to denied path (${targetBase}) per .agents/guardrails.json denyPaths.`,
    };
  }
  const lock = ctx.policy.stageLock;
  if (matchesActivePathList(lock?.lockedPaths, "stage-locked-path", targetAbs, ctx)) {
    return {
      ruleId: "stage-locked-path",
      reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked write to holdout/locked path (${targetBase}) during stage "${lock.stage}" (.agents/.stage).`,
    };
  }
  return null;
}

function evaluateDeterministicPreToolUse(payload, env = process.env) {
  const wsRoot = resolveWorkspace(payload);
  const policy = loadPolicy(wsRoot, env);
  const pass = { decision: policy.passDecision };
  if (policy.mode === "off") return { response: pass, hit: null, grayZone: null, auditPath: "", policy, wsRoot };

  const auditPath = resolveAuditLogPath(env);
  const toolName = String(payload?.toolCall?.name || "")
    .trim()
    .toLowerCase();
  const args = payload?.toolCall?.args && typeof payload.toolCall.args === "object" ? payload.toolCall.args : {};
  const enforce = policy.mode === "enforce";
  const disabled = new Set(Array.isArray(policy.disabledRules) ? policy.disabledRules : []);
  const isRuleDisabled = (id) => disabled.has(String(id || "").toLowerCase());

  const makeResult = (
    response,
    wouldDecision,
    ruleId,
    target,
    actualDecision = enforce ? wouldDecision : policy.passDecision,
    grayZone = null,
  ) => ({
    response,
    hit: {
      payload,
      wsRoot,
      policy,
      tool: toolName,
      decision: actualDecision,
      wouldDecision,
      ruleId,
      target,
    },
    grayZone: enforce && actualDecision === "force_ask" && GRAY_ZONE_ELIGIBLE_RULES.has(ruleId) ? grayZone : null,
    auditPath,
    policy,
    wsRoot,
    toolName,
  });

  // 1. File write & edit guards (strictest first: denyPaths -> secret deny -> sensitive force_ask -> config-tampering -> anti-clobber)
  if (FULL_WRITE_TOOLS.has(toolName) || EDIT_TOOLS.has(toolName)) {
    const rawTarget = String(args?.Path ?? args?.TargetFile ?? "").trim();
    const targetAbs = rawTarget ? path.resolve(wsRoot || ".", rawTarget) : "";
    const targetBase = targetAbs ? path.basename(targetAbs) : "";
    const content = collectWriteText(toolName, args);

    const blockedPath = matchBlockedWritePath({ policy, wsRoot, isRuleDisabled }, targetAbs, targetBase);
    if (blockedPath) {
      const response = enforce ? { decision: "deny", reason: blockedPath.reason } : pass;
      return makeResult(response, "deny", blockedPath.ruleId, targetBase);
    }

    if (policy.blockSecrets && content) {
      const hits = scanTextForSecrets(content).filter((h) => !isRuleDisabled(h.ruleId));
      if (hits.length > 0) {
        const first = hits[0];
        const response = enforce
          ? {
              decision: "deny",
              reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked secret leak (${first.ruleId} at line ${first.line}): ${first.message}. Use // guardrails-ignore(${first.ruleId}) only on synthetic test fixtures.`,
            }
          : pass;
        return makeResult(response, "deny", first.ruleId, targetBase);
      }
    }

    const writeCtx = {
      policy,
      wsRoot,
      isRuleDisabled,
      exemptTarget: isExemptWriteTarget(policy, wsRoot, targetAbs),
    };

    if (shouldFlagSensitiveWrite(writeCtx, targetAbs)) {
      const response = enforce
        ? {
            decision: "force_ask",
            reason: `[agy-guardrails@${PLUGIN_VERSION}] Write targets sensitive credential/env file: ${targetBase}`,
          }
        : pass;
      return makeResult(response, "force_ask", "sensitive-file", targetBase);
    }

    if (
      policy.guardConfigTampering &&
      !isRuleDisabled("config-tampering") &&
      targetAbs &&
      isProtectedConfigModification(targetAbs)
    ) {
      const cfgDecision = policy.profile === "strict" ? "deny" : "force_ask";
      const reason = `[agy-guardrails@${PLUGIN_VERSION}] Linter/formatter config protection (config-tampering): modifying existing ${targetBase}; fix the source code instead or confirm intentional config change.`;
      const response = enforce ? { decision: cfgDecision, reason } : pass;
      return makeResult(
        response,
        cfgDecision,
        "config-tampering",
        targetBase,
        enforce ? cfgDecision : policy.passDecision,
        {
          tool: toolName,
          ruleId: "config-tampering",
          target: targetBase,
          detail: `${toolName} targeting linter/formatter config ${targetBase} (payload bytes: ${Buffer.byteLength(content, "utf8")})`,
          reason,
        },
      );
    }

    const isOverwrite = FULL_WRITE_TOOLS.has(toolName) && args?.Overwrite !== false && args?.Append !== true;
    if (shouldCheckClobberWrite(writeCtx, targetAbs, isOverwrite, content)) {
      const clobber = checkDirtyOrLargeShrink(targetAbs, content, policy);
      if (clobber && !isRuleDisabled(clobber.code)) {
        const reason = `[agy-guardrails@${PLUGIN_VERSION}] Anti-clobber (${clobber.code}): ${clobber.reason}`;
        const response = enforce ? { decision: "force_ask", reason } : pass;
        return makeResult(
          response,
          "force_ask",
          clobber.code,
          targetBase,
          enforce ? "force_ask" : policy.passDecision,
          {
            tool: toolName,
            ruleId: clobber.code,
            target: targetBase,
            detail: `${toolName} full overwrite on ${targetBase}: ${clobber.reason}`,
            reason,
          },
        );
      }
    }

    return { response: pass, hit: null, grayZone: null, auditPath, policy, wsRoot, toolName };
  }

  // 2. Shell command guards (denyCommands, inline secret leaks, git hook bypass, destructive commands, noisy-command overwrite)
  if (toolName === "run_command") {
    const cmd = typeof args?.CommandLine === "string" ? args.CommandLine : "";
    if (!cmd.trim()) return { response: pass, hit: null, grayZone: null, auditPath: "", policy, wsRoot, toolName };

    if (policy.denyCommands.length > 0) {
      const deniedPat = matchDenyPattern(cmd, policy.denyCommands);
      if (deniedPat) {
        const response = enforce
          ? {
              decision: "deny",
              reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked command matching .agents/guardrails.json denyCommands (${deniedPat}).`,
            }
          : pass;
        return makeResult(response, "deny", "deny-command", redactSnippetForAudit(cmd, 240));
      }
    }

    if (policy.blockSecrets) {
      const hits = scanTextForSecrets(cmd).filter((h) => !isRuleDisabled(h.ruleId));
      if (hits.length > 0) {
        const first = hits[0];
        // Never log command arguments when a literal secret was matched — log executable head only.
        const cmdBin = (cmd.trim().split(/\s+/)[0] || "cmd").slice(0, 32);
        const response = enforce
          ? {
              decision: "deny",
              reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked command containing literal secret (${first.ruleId}): ${first.message}.`,
            }
          : pass;
        return makeResult(response, "deny", first.ruleId, cmdBin);
      }
    }

    if (policy.guardGitHookBypass && !isRuleDisabled("git-hook-bypass")) {
      const bypass = matchGitHookBypass(cmd);
      if (bypass) {
        const bypassDecision = policy.profile === "minimal" ? "force_ask" : "deny";
        const response = enforce
          ? {
              decision: bypassDecision,
              reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked ${bypass.id}: ${bypass.message}. Fix the failing hook check instead of skipping hooks.`,
            }
          : pass;
        return makeResult(response, bypassDecision, bypass.id, redactSnippetForAudit(cmd, 240));
      }
    }

    if (policy.guardDestructiveCommands) {
      const danger = matchDestructiveCommand(cmd);
      if (danger && !isRuleDisabled(danger.id)) {
        const reason = `[agy-guardrails@${PLUGIN_VERSION}] Destructive command (${danger.id}): ${danger.message}. Confirm before executing.`;
        const response = enforce ? { decision: "force_ask", reason } : pass;
        return makeResult(
          response,
          "force_ask",
          danger.id,
          redactSnippetForAudit(cmd, 240),
          enforce ? "force_ask" : policy.passDecision,
          {
            tool: toolName,
            ruleId: danger.id,
            target: redactSnippetForAudit(cmd, 240),
            detail: cmd,
            reason,
          },
        );
      }
    }

    if (policy.rewriteNoisyCommands) {
      const rewritten = rewriteNoisyCommand(cmd);
      if (rewritten) {
        const response = enforce
          ? {
              decision: policy.passDecision,
              overwrite: { CommandLine: rewritten.command },
            }
          : pass;
        return makeResult(
          response,
          "rewrite",
          `rewrite:${rewritten.reason}`,
          redactSnippetForAudit(cmd, 240),
          policy.passDecision,
        );
      }
    }

    return { response: pass, hit: null, grayZone: null, auditPath, policy, wsRoot, toolName };
  }

  return { response: pass, hit: null, grayZone: null, auditPath, policy, wsRoot, toolName: toolName || "other" };
}

function finalizeAudit(evalRes, decisionGateMeta = null) {
  if (!evalRes.auditPath) return;
  if (evalRes.hit) {
    recordAudit(evalRes.auditPath, { ...evalRes.hit, decisionGate: decisionGateMeta });
    return;
  }
  touchLastSeen(evalRes.auditPath, {
    ts: new Date().toISOString(),
    v: PLUGIN_VERSION,
    mode: evalRes.policy.mode,
    profile: evalRes.policy.profile,
    tool: evalRes.toolName || "other",
  });
}

export function handlePreToolUse(payload, env = process.env) {
  const evalRes = evaluateDeterministicPreToolUse(payload, env);
  finalizeAudit(evalRes);
  return evalRes.response;
}

/**
 * Async `PreToolUse` entrypoint that layers opt-in `gemini-decision-2` gray-zone
 * verification ONLY on eligible `force_ask` hits (`0ms` / `$0` on `allow` and hard `deny`).
 * Fails closed to the deterministic `force_ask` response on any error or timeout.
 */
function buildDecisionGateMeta(gate) {
  const meta = { status: gate.status };
  if (gate.model) meta.model = gate.model;
  if (gate.fallbackFrom) meta.fallbackFrom = gate.fallbackFrom;
  if (gate.error) meta.error = String(gate.error).slice(0, 120);
  if (typeof gate.pBenign === "number") meta.pBenign = gate.pBenign;
  if (typeof gate.pMalicious === "number") meta.pMalicious = gate.pMalicious;
  if (typeof gate.riskScore === "number") meta.riskScore = gate.riskScore;
  if (typeof gate.latencyMs === "number") meta.latencyMs = gate.latencyMs;
  return meta;
}

export async function handlePreToolUseAsync(payload, env = process.env, opts = {}) {
  const evalRes = evaluateDeterministicPreToolUse(payload, env);
  if (typeof opts.setFallback === "function") {
    opts.setFallback(evalRes.response);
  }
  if (!evalRes.grayZone) {
    finalizeAudit(evalRes);
    return evalRes.response;
  }

  let enabled = false;
  try {
    enabled = resolveGuardrailsDecisionEnabled(env, opts);
  } catch {
    finalizeAudit(evalRes);
    return evalRes.response;
  }
  if (!enabled) {
    finalizeAudit(evalRes);
    return evalRes.response;
  }

  const effectiveOpts = { ...opts };
  if (Number.isFinite(opts.deadlineAt)) {
    const remainingMs = Math.floor(opts.deadlineAt - Date.now() - 350);
    if (remainingMs < 400) {
      finalizeAudit(evalRes, { status: "budget_exceeded" });
      return evalRes.response;
    }
    const requested = Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : DEFAULT_GUARD_DECISION_TIMEOUT_MS;
    effectiveOpts.timeoutMs = Math.min(requested, remainingMs);
  }

  let gate;
  try {
    gate = await evaluateGuardrailsGrayZone(evalRes.grayZone, env, effectiveOpts);
  } catch {
    finalizeAudit(evalRes, { status: "gate_exception" });
    return evalRes.response;
  }
  const decisionGateMeta = buildDecisionGateMeta(gate);

  if (gate.ok && gate.action === "escalate_deny") {
    const escalated = {
      decision: "deny",
      reason: `${evalRes.response.reason} [decision-2 escalated to deny: pMalicious=${gate.pMalicious}, risk=${gate.riskScore ?? "n/a"}]`,
    };
    if (evalRes.hit) evalRes.hit.decision = "deny";
    finalizeAudit(evalRes, decisionGateMeta);
    return escalated;
  }

  if (gate.ok && gate.action === "downgrade_allow") {
    const downgraded = { decision: evalRes.policy.passDecision };
    if (evalRes.hit) evalRes.hit.decision = evalRes.policy.passDecision;
    finalizeAudit(evalRes, decisionGateMeta);
    return downgraded;
  }

  finalizeAudit(evalRes, decisionGateMeta);
  return evalRes.response;
}

export async function runCli() {
  const deadlineAt = Date.now() + 4_500;
  const stopWatchdog = installHookWatchdog(4_500);
  try {
    const raw = (await readBoundedStdinAsync()).trim();
    const payload = raw ? JSON.parse(raw) : {};
    const out = await handlePreToolUseAsync(payload && typeof payload === "object" ? payload : {}, process.env, {
      deadlineAt,
      setFallback: stopWatchdog.setFallback,
    });
    process.stdout.write(`${JSON.stringify(out)}\n`);
    return 0;
  } catch {
    process.stdout.write(`${JSON.stringify({ decision: "allow" })}\n`);
    return 0;
  } finally {
    stopWatchdog();
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  runCli().then((code) => {
    process.exitCode = code;
  });
}
