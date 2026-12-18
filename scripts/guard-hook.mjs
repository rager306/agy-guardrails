#!/usr/bin/env node
/**
 * Antigravity `PreToolUse` safety guardrail handler (`agy-guardrails`).
 * Always emits an explicit `decision` (`allow` | `ask` | `force_ask` | `deny`)
 * because Antigravity treats `{}` in `PreToolUse` as a tool denial.
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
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

function recordAudit(auditPath, { payload, wsRoot, policy, tool, decision, wouldDecision, ruleId, target }) {
  if (!auditPath) return;
  const ts = new Date().toISOString();
  appendAuditEvent(auditPath, {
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
  });
  touchLastSeen(auditPath, { ts, v: PLUGIN_VERSION, mode: policy.mode, profile: policy.profile, tool });
}

export function handlePreToolUse(payload, env = process.env) {
  const wsRoot = resolveWorkspace(payload);
  const policy = loadPolicy(wsRoot, env);
  const pass = { decision: policy.passDecision };
  if (policy.mode === "off") return pass;

  const auditPath = resolveAuditLogPath(env);
  const toolName = String(payload?.toolCall?.name || "")
    .trim()
    .toLowerCase();
  const args = payload?.toolCall?.args && typeof payload.toolCall.args === "object" ? payload.toolCall.args : {};
  const enforce = policy.mode === "enforce";
  const disabled = new Set(Array.isArray(policy.disabledRules) ? policy.disabledRules : []);
  const isRuleDisabled = (id) => disabled.has(String(id || "").toLowerCase());

  const logHit = (wouldDecision, ruleId, target, actualDecision = enforce ? wouldDecision : policy.passDecision) => {
    recordAudit(auditPath, {
      payload,
      wsRoot,
      policy,
      tool: toolName,
      decision: actualDecision,
      wouldDecision,
      ruleId,
      target,
    });
  };

  // 1. File write & edit guards (strictest first: denyPaths -> secret deny -> sensitive force_ask -> config-tampering -> anti-clobber)
  if (FULL_WRITE_TOOLS.has(toolName) || EDIT_TOOLS.has(toolName)) {
    const rawTarget = String(args?.Path ?? args?.TargetFile ?? "").trim();
    const targetAbs = rawTarget ? path.resolve(wsRoot || ".", rawTarget) : "";
    const targetBase = targetAbs ? path.basename(targetAbs) : "";
    const content = collectWriteText(toolName, args);

    if (policy.denyPaths.length > 0 && targetAbs && isSensitiveTargetPath(targetAbs, policy.denyPaths, wsRoot)) {
      logHit("deny", "deny-path", targetBase);
      if (enforce) {
        return {
          decision: "deny",
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked write to denied path (${targetBase}) per .agents/guardrails.json denyPaths.`,
        };
      }
      return pass;
    }

    if (policy.blockSecrets && content) {
      const hits = scanTextForSecrets(content).filter((h) => !isRuleDisabled(h.ruleId));
      if (hits.length > 0) {
        const first = hits[0];
        logHit("deny", first.ruleId, targetBase);
        if (enforce) {
          return {
            decision: "deny",
            reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked secret leak (${first.ruleId} at line ${first.line}): ${first.message}. Use // guardrails-ignore(${first.ruleId}) only on synthetic test fixtures.`,
          };
        }
        return pass;
      }
    }

    if (
      policy.guardSensitiveFiles &&
      !isRuleDisabled("sensitive-file") &&
      targetAbs &&
      isSensitiveTargetPath(targetAbs, policy.sensitiveFilePatterns, wsRoot)
    ) {
      logHit("force_ask", "sensitive-file", targetBase);
      if (enforce) {
        return {
          decision: "force_ask",
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Write targets sensitive credential/env file: ${targetBase}`,
        };
      }
      return pass;
    }

    if (
      policy.guardConfigTampering &&
      !isRuleDisabled("config-tampering") &&
      targetAbs &&
      isProtectedConfigModification(targetAbs)
    ) {
      const cfgDecision = policy.profile === "strict" ? "deny" : "force_ask";
      logHit(cfgDecision, "config-tampering", targetBase);
      if (enforce) {
        return {
          decision: cfgDecision,
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Linter/formatter config protection (config-tampering): modifying existing ${targetBase}; fix the source code instead or confirm intentional config change.`,
        };
      }
      return pass;
    }

    const isOverwrite = FULL_WRITE_TOOLS.has(toolName) && args?.Overwrite !== false && args?.Append !== true;
    if (policy.guardDirtyOverwrite && isOverwrite && targetAbs && typeof content === "string") {
      const clobber = checkDirtyOrLargeShrink(targetAbs, content, policy);
      if (clobber && !isRuleDisabled(clobber.code)) {
        logHit("force_ask", clobber.code, targetBase);
        if (enforce) {
          return {
            decision: "force_ask",
            reason: `[agy-guardrails@${PLUGIN_VERSION}] Anti-clobber (${clobber.code}): ${clobber.reason}`,
          };
        }
        return pass;
      }
    }

    if (auditPath) {
      touchLastSeen(auditPath, {
        ts: new Date().toISOString(),
        v: PLUGIN_VERSION,
        mode: policy.mode,
        profile: policy.profile,
        tool: toolName,
      });
    }
    return pass;
  }

  // 2. Shell command guards (denyCommands, inline secret leaks, git hook bypass, destructive commands, noisy-command overwrite)
  if (toolName === "run_command") {
    const cmd = typeof args?.CommandLine === "string" ? args.CommandLine : "";
    if (!cmd.trim()) return pass;

    if (policy.denyCommands.length > 0) {
      const deniedPat = matchDenyPattern(cmd, policy.denyCommands);
      if (deniedPat) {
        logHit("deny", "deny-command", redactSnippetForAudit(cmd, 72));
        if (enforce) {
          return {
            decision: "deny",
            reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked command matching .agents/guardrails.json denyCommands (${deniedPat}).`,
          };
        }
        return pass;
      }
    }

    if (policy.blockSecrets) {
      const hits = scanTextForSecrets(cmd).filter((h) => !isRuleDisabled(h.ruleId));
      if (hits.length > 0) {
        const first = hits[0];
        // Never log command arguments when a literal secret was matched — log executable head only.
        const cmdBin = (cmd.trim().split(/\s+/)[0] || "cmd").slice(0, 32);
        logHit("deny", first.ruleId, cmdBin);
        if (enforce) {
          return {
            decision: "deny",
            reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked command containing literal secret (${first.ruleId}): ${first.message}.`,
          };
        }
        return pass;
      }
    }

    if (policy.guardGitHookBypass && !isRuleDisabled("git-hook-bypass")) {
      const bypass = matchGitHookBypass(cmd);
      if (bypass) {
        const bypassDecision = policy.profile === "minimal" ? "force_ask" : "deny";
        logHit(bypassDecision, bypass.id, redactSnippetForAudit(cmd, 72));
        if (enforce) {
          return {
            decision: bypassDecision,
            reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked ${bypass.id}: ${bypass.message}. Fix the failing hook check instead of skipping hooks.`,
          };
        }
        return pass;
      }
    }

    if (policy.guardDestructiveCommands) {
      const danger = matchDestructiveCommand(cmd);
      if (danger && !isRuleDisabled(danger.id)) {
        logHit("force_ask", danger.id, redactSnippetForAudit(cmd, 72));
        if (enforce) {
          return {
            decision: "force_ask",
            reason: `[agy-guardrails@${PLUGIN_VERSION}] Destructive command (${danger.id}): ${danger.message}. Confirm before executing.`,
          };
        }
        return pass;
      }
    }

    if (policy.rewriteNoisyCommands) {
      const rewritten = rewriteNoisyCommand(cmd);
      if (rewritten) {
        logHit("rewrite", `rewrite:${rewritten.reason}`, redactSnippetForAudit(cmd, 72), policy.passDecision);
        if (enforce) {
          return {
            decision: policy.passDecision,
            overwrite: { CommandLine: rewritten.command },
          };
        }
        return pass;
      }
    }

    if (auditPath) {
      touchLastSeen(auditPath, {
        ts: new Date().toISOString(),
        v: PLUGIN_VERSION,
        mode: policy.mode,
        profile: policy.profile,
        tool: toolName,
      });
    }
    return pass;
  }

  if (auditPath) {
    touchLastSeen(auditPath, {
      ts: new Date().toISOString(),
      v: PLUGIN_VERSION,
      mode: policy.mode,
      profile: policy.profile,
      tool: toolName || "other",
    });
  }
  return pass;
}

export async function runCli() {
  const stopWatchdog = installHookWatchdog(4_500);
  try {
    const raw = (await readBoundedStdinAsync()).trim();
    const payload = raw ? JSON.parse(raw) : {};
    const out = handlePreToolUse(payload && typeof payload === "object" ? payload : {}, process.env);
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
