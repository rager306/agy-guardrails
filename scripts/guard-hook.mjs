#!/usr/bin/env node
/**
 * Antigravity `PreToolUse` safety guardrail handler (`agy-guardrails`).
 * Always emits an explicit `decision` (`allow` | `ask` | `force_ask` | `deny`)
 * because Antigravity treats `{}` in `PreToolUse` as a tool denial.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  checkDirtyOrLargeShrink,
  isSensitiveTargetPath,
  loadPolicy,
  matchDenyPattern,
  matchDestructiveCommand,
  readPluginVersion,
  rewriteNoisyCommand,
  scanTextForSecrets,
  stripBom,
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
  if (toolName === "edit_file" || toolName === "replace_file_content") {
    return String(args?.Replacement ?? args?.ReplacementContent ?? "");
  }
  if (toolName === "multi_replace_file_content" && Array.isArray(args?.ReplacementChunks)) {
    return args.ReplacementChunks.map((c) => String(c?.ReplacementContent ?? "")).join("\n");
  }
  return "";
}

export function handlePreToolUse(payload, env = process.env) {
  const wsRoot = resolveWorkspace(payload);
  const policy = loadPolicy(wsRoot, env);
  const pass = { decision: policy.passDecision };
  if (policy.mode === "off") return pass;

  const toolName = String(payload?.toolCall?.name || "")
    .trim()
    .toLowerCase();
  const args = payload?.toolCall?.args && typeof payload.toolCall.args === "object" ? payload.toolCall.args : {};
  const enforce = policy.mode === "enforce";

  // 1. File write & edit guards (strictest first: secret deny -> sensitive force_ask -> anti-clobber force_ask)
  if (FULL_WRITE_TOOLS.has(toolName) || EDIT_TOOLS.has(toolName)) {
    const rawTarget = String(args?.Path ?? args?.TargetFile ?? "").trim();
    const targetAbs = rawTarget ? path.resolve(wsRoot || ".", rawTarget) : "";
    const content = collectWriteText(toolName, args);

    if (policy.denyPaths.length > 0 && targetAbs && isSensitiveTargetPath(targetAbs, policy.denyPaths, wsRoot)) {
      if (enforce) {
        return {
          decision: "deny",
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked write to denied path (${path.basename(targetAbs)}) per .agents/guardrails.json denyPaths.`,
        };
      }
      return pass;
    }

    if (policy.blockSecrets && content) {
      const hits = scanTextForSecrets(content);
      if (hits.length > 0 && enforce) {
        const first = hits[0];
        return {
          decision: "deny",
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked secret leak (${first.ruleId} at line ${first.line}): ${first.message}. Use // guardrails-ignore(${first.ruleId}) only on synthetic test fixtures.`,
        };
      }
    }

    if (policy.guardSensitiveFiles && targetAbs && isSensitiveTargetPath(targetAbs, policy.sensitiveFilePatterns)) {
      if (enforce) {
        return {
          decision: "force_ask",
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Write targets sensitive credential/env file: ${path.basename(targetAbs)}`,
        };
      }
      return pass;
    }

    const isOverwrite = FULL_WRITE_TOOLS.has(toolName) && args?.Overwrite !== false && args?.Append !== true;
    if (policy.guardDirtyOverwrite && isOverwrite && targetAbs && typeof content === "string") {
      const clobber = checkDirtyOrLargeShrink(targetAbs, content, policy);
      if (clobber && enforce) {
        return {
          decision: "force_ask",
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Anti-clobber (${clobber.code}): ${clobber.reason}`,
        };
      }
    }

    return pass;
  }

  // 2. Shell command guards (inline secret leaks, destructive commands, noisy-command overwrite)
  if (toolName === "run_command") {
    const cmd = typeof args?.CommandLine === "string" ? args.CommandLine : "";
    if (!cmd.trim()) return pass;

    if (policy.denyCommands.length > 0) {
      const deniedPat = matchDenyPattern(cmd, policy.denyCommands);
      if (deniedPat && enforce) {
        return {
          decision: "deny",
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked command matching .agents/guardrails.json denyCommands (${deniedPat}).`,
        };
      }
    }

    if (policy.blockSecrets) {
      const hits = scanTextForSecrets(cmd);
      if (hits.length > 0 && enforce) {
        const first = hits[0];
        return {
          decision: "deny",
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Blocked command containing literal secret (${first.ruleId}): ${first.message}.`,
        };
      }
    }

    if (policy.guardDestructiveCommands) {
      const danger = matchDestructiveCommand(cmd);
      if (danger && enforce) {
        return {
          decision: "force_ask",
          reason: `[agy-guardrails@${PLUGIN_VERSION}] Destructive command (${danger.id}): ${danger.message}. Confirm before executing.`,
        };
      }
    }

    if (enforce && policy.rewriteNoisyCommands) {
      const rewritten = rewriteNoisyCommand(cmd);
      if (rewritten) {
        return {
          decision: policy.passDecision,
          overwrite: { CommandLine: rewritten.command },
        };
      }
    }

    return pass;
  }

  return pass;
}

export function runCli() {
  try {
    const raw = stripBom(fs.readFileSync(0, "utf8")).trim();
    const payload = raw ? JSON.parse(raw) : {};
    const out = handlePreToolUse(payload && typeof payload === "object" ? payload : {}, process.env);
    process.stdout.write(`${JSON.stringify(out)}\n`);
    return 0;
  } catch {
    process.stdout.write(`${JSON.stringify({ decision: "allow" })}\n`);
    return 0;
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  process.exitCode = runCli();
}
