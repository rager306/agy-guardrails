#!/usr/bin/env node
/**
 * Offline workspace secret/safety scanner and policy status CLI (`agy-guardrails`).
 * Supports declarative `--extra-rules <json>` so private wrappers can extend
 * rules without duplicating scanning logic or leaking private names.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  attachStdoutEpipeHandler,
  isLikelyBinaryFile,
  isSensitiveTargetPath,
  loadPolicy,
  parseIgnoredRules,
  readJsonFileSafe,
  readPluginVersion,
  resolveDefaultAuditPaths,
  resolveGeminiConfigDir,
  scanTextForSecrets,
  stripBom,
} from "./guard-lib.mjs";

const PLUGIN_VERSION = readPluginVersion(import.meta.url);
const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", "target", ".next", ".venv", "__pycache__"]);
const SKILL_SCRIPT_RE = /^((?:\.agents\/)?skills\/[^/]+)\/scripts\/.+/i;
const EXTERNAL_URL_RE = /\bhttps?:\/\/(?:\[[0-9a-fA-F:]+\]|[^\s"'`<>)\]}]+)[^\s"'`<>)\]}]*(?![\w-])/gi;
const IGNORED_URL_HOSTS = new Set([
  "localhost",
  "127.0.0.1",
  "0.0.0.0",
  "::1",
  "example.com",
  "example.org",
  "example.net",
  "antigravity.google",
]);

function escapeRegex(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function docMentionsHost(docLower, host) {
  return new RegExp(`(?:^|[^a-z0-9.-])${escapeRegex(host)}(?=$|[^a-z0-9.-])`).test(docLower);
}

function listWorkspaceFiles(wsRoot) {
  const gitRes = spawnSync(
    "git",
    ["-C", wsRoot, "-c", "core.quotepath=false", "ls-files", "-z", "-co", "--exclude-standard"],
    {
      encoding: "utf8",
      timeout: 5000,
      windowsHide: true,
    },
  );
  if (gitRes.status === 0 && !gitRes.error) {
    return String(gitRes.stdout || "")
      .split("\0")
      .filter(Boolean)
      .map((rel) => path.resolve(wsRoot, rel))
      .filter((abs) => {
        try {
          return fs.existsSync(abs) && fs.lstatSync(abs).isFile();
        } catch {
          return false;
        }
      });
  }

  const out = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) walk(full);
      } else if (ent.isFile()) {
        out.push(full);
      }
    }
  };
  walk(wsRoot);
  return out;
}

export function loadExtraRules(extraRulesPath) {
  if (!extraRulesPath) return [];
  const raw = readJsonFileSafe(path.resolve(extraRulesPath));
  if (!Array.isArray(raw)) {
    throw new Error(`Invalid extra rules JSON (expected array): ${extraRulesPath}`);
  }
  const out = [];
  for (const item of raw) {
    if (!item || typeof item.id !== "string" || typeof item.pattern !== "string") continue;
    const safeFlags = String(item.flags || "").replace(/[gy]/g, "");
    out.push({
      id: item.id,
      severity: item.severity || "HIGH",
      regex: new RegExp(item.pattern, safeFlags),
      message: item.message || item.id,
    });
  }
  return out;
}

export function scanWorkspace(wsRoot, opts = {}) {
  const absRoot = path.resolve(wsRoot);
  const policy = loadPolicy(absRoot, opts.env ?? process.env);
  const extraRules = Array.isArray(opts.extraRules) ? opts.extraRules : [];
  const files = listWorkspaceFiles(absRoot);
  const findings = [];
  const skillDocCache = new Map();
  let scannedFiles = 0;

  const getSkillDocLower = (skillRelDir) => {
    if (skillDocCache.has(skillRelDir)) return skillDocCache.get(skillRelDir);
    const mdPath = path.join(absRoot, skillRelDir, "SKILL.md");
    let text = null;
    try {
      if (fs.existsSync(mdPath) && fs.statSync(mdPath).isFile()) {
        text = stripBom(fs.readFileSync(mdPath, "utf8")).toLowerCase();
      }
    } catch {
      text = null;
    }
    skillDocCache.set(skillRelDir, text);
    return text;
  };

  for (const absFile of files) {
    const rel = path.relative(absRoot, absFile).replace(/\\/g, "/");
    if (policy.guardSensitiveFiles && isSensitiveTargetPath(rel, policy.sensitiveFilePatterns)) {
      findings.push({
        file: rel,
        line: 1,
        ruleId: "sensitive-file",
        severity: "WARN",
        message: `Sensitive credential/env file present in workspace: ${rel}`,
      });
    }
    let st;
    try {
      st = fs.statSync(absFile);
    } catch {
      continue;
    }
    if (st.size === 0 || st.size > 1024 * 1024 || isLikelyBinaryFile(absFile)) continue;
    let raw;
    try {
      raw = stripBom(fs.readFileSync(absFile, "utf8"));
    } catch {
      continue;
    }
    scannedFiles += 1;
    for (const hit of scanTextForSecrets(raw, extraRules)) {
      findings.push({ file: rel, ...hit });
    }

    const skillMatch = SKILL_SCRIPT_RE.exec(rel);
    if (skillMatch) {
      const skillDocLower = getSkillDocLower(skillMatch[1]);
      if (skillDocLower !== null) {
        const reportedHosts = new Set();
        const rawLines = raw.split(/\r?\n/);
        for (let i = 0; i < rawLines.length; i += 1) {
          const line = rawLines[i];
          const ignored = parseIgnoredRules(line);
          if (ignored?.all || ignored?.ids.has("skill-undisclosed-url")) continue;
          EXTERNAL_URL_RE.lastIndex = 0;
          let m = EXTERNAL_URL_RE.exec(line);
          while (m !== null) {
            const candidate = m[0].replace(/[.,;:!?]+$/, "");
            try {
              const host = new URL(candidate).hostname.toLowerCase().replace(/^\[|\]$/g, "");
              if (
                host &&
                !IGNORED_URL_HOSTS.has(host) &&
                !host.endsWith(".localhost") &&
                !docMentionsHost(skillDocLower, host) &&
                !reportedHosts.has(host)
              ) {
                reportedHosts.add(host);
                findings.push({
                  file: rel,
                  line: i + 1,
                  ruleId: "skill-undisclosed-url",
                  severity: "INFO",
                  message: `Skill script references external host "${host}" not mentioned in ${skillMatch[1]}/SKILL.md`,
                });
              }
            } catch {
              // ignore malformed URL template literals
            }
            m = EXTERNAL_URL_RE.exec(line);
          }
        }
      }
    }
  }

  return {
    pluginVersion: PLUGIN_VERSION,
    workspace: absRoot,
    scannedFiles,
    findingsCount: findings.length,
    findings,
  };
}

export function getGuardrailsStatus(wsRoot, opts = {}) {
  const absRoot = path.resolve(wsRoot);
  const env = opts.env ?? process.env;
  const policy = loadPolicy(absRoot, env);
  const globalHooksPath = path.join(resolveGeminiConfigDir({ env, homeDir: opts.homeDir }), "hooks.json");
  const globalHooks = readJsonFileSafe(globalHooksPath);
  const overlappingCommandGuard = Boolean(globalHooks?.["workflow-hygiene-command-guard"]);

  const warnings = [...(policy.policyWarnings || [])];
  if (overlappingCommandGuard) {
    warnings.push(
      "Global `workflow-hygiene-command-guard` is installed in hooks.json; disable one noisy-command rewriter (`AGY_GUARDRAILS_REWRITE=0` or uninstall `workflow-hygiene-command-guard`) to avoid duplicate PreToolUse rewrites.",
    );
  }
  return {
    pluginVersion: PLUGIN_VERSION,
    workspace: absRoot,
    policy,
    overlappingCommandGuard,
    warnings,
  };
}

export function getGuardrailsStats(opts = {}) {
  const sources = resolveDefaultAuditPaths({
    env: opts.env ?? process.env,
    homeDir: opts.homeDir,
    auditFile: opts.auditFile,
  });
  const days = Number.isFinite(opts.days) && opts.days > 0 ? opts.days : 0;
  const limit = Number.isFinite(opts.limit) && opts.limit >= 0 ? Math.floor(opts.limit) : 10;
  const cutoffMs = days > 0 ? Date.now() - days * 86_400_000 : 0;

  const events = [];
  const lastSeenBySurface = {};
  const auditFiles = [];

  for (const src of sources) {
    const marker = readJsonFileSafe(src.lastSeenPath);
    if (marker && typeof marker === "object") {
      lastSeenBySurface[src.surface] = marker;
    }
    if (!fs.existsSync(src.path)) continue;
    auditFiles.push({ surface: src.surface, path: src.path });
    let raw = "";
    try {
      raw = stripBom(fs.readFileSync(src.path, "utf8"));
    } catch {
      continue;
    }
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let ev;
      try {
        ev = JSON.parse(trimmed);
      } catch {
        continue;
      }
      if (!ev || typeof ev !== "object") continue;
      if (cutoffMs > 0) {
        const t = Date.parse(String(ev.ts || ""));
        if (!Number.isFinite(t) || t < cutoffMs) continue;
      }
      events.push({ surface: src.surface, ...ev });
    }
  }

  events.sort((a, b) => String(a.ts || "").localeCompare(String(b.ts || "")));

  const bySurface = {};
  const byMode = {};
  const byDecision = {};
  const byWouldDecision = {};
  const byRule = {};
  const byTool = {};
  const bump = (map, key) => {
    const k = String(key || "unknown");
    map[k] = (map[k] || 0) + 1;
  };
  for (const ev of events) {
    bump(bySurface, ev.surface);
    bump(byMode, ev.mode);
    bump(byDecision, ev.decision);
    bump(byWouldDecision, ev.wouldDecision);
    bump(byRule, ev.ruleId);
    bump(byTool, ev.tool);
  }

  return {
    pluginVersion: PLUGIN_VERSION,
    days: days || null,
    totalEvents: events.length,
    auditFiles,
    lastSeenBySurface,
    bySurface,
    byMode,
    byDecision,
    byWouldDecision,
    byRule,
    byTool,
    recent: limit > 0 ? events.slice(-limit) : [],
  };
}

export function parseCliArgs(argv) {
  const opts = {
    cmd: "",
    workspace: process.cwd(),
    extraRulesPath: "",
    auditFile: "",
    days: 0,
    limit: 10,
    json: false,
    strict: false,
    help: false,
    error: "",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") opts.help = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--strict") opts.strict = true;
    else if (a === "--workspace") {
      if (i + 1 >= argv.length) {
        opts.error = "Missing value for --workspace";
        return opts;
      }
      opts.workspace = argv[++i];
    } else if (a === "--extra-rules") {
      if (i + 1 >= argv.length) {
        opts.error = "Missing value for --extra-rules";
        return opts;
      }
      opts.extraRulesPath = argv[++i];
    } else if (a === "--audit-file") {
      if (i + 1 >= argv.length) {
        opts.error = "Missing value for --audit-file";
        return opts;
      }
      opts.auditFile = argv[++i];
    } else if (a === "--days") {
      if (i + 1 >= argv.length) {
        opts.error = "Missing value for --days";
        return opts;
      }
      const n = Number(argv[++i]);
      if (!Number.isFinite(n) || n < 0) {
        opts.error = "Invalid numeric value for --days";
        return opts;
      }
      opts.days = n;
    } else if (a === "--limit") {
      if (i + 1 >= argv.length) {
        opts.error = "Missing value for --limit";
        return opts;
      }
      const n = Number(argv[++i]);
      if (!Number.isFinite(n) || n < 0) {
        opts.error = "Invalid numeric value for --limit";
        return opts;
      }
      opts.limit = Math.floor(n);
    } else if (a.startsWith("-")) {
      opts.error = `Unknown option: ${a}`;
      return opts;
    } else if (!opts.cmd) {
      opts.cmd = a;
    } else {
      opts.error = `Unexpected argument: ${a}`;
      return opts;
    }
  }
  if (!opts.cmd) opts.cmd = "scan";
  if (!opts.help && !["scan", "status", "stats"].includes(opts.cmd)) {
    opts.error = `Unknown command: ${opts.cmd}`;
  }
  return opts;
}

export function runCli(argv = process.argv.slice(2)) {
  attachStdoutEpipeHandler();
  const opts = parseCliArgs(argv);
  if (opts.help) {
    process.stdout.write(
      "Usage: node scripts/guard-cli.mjs <scan|status|stats> [--workspace <dir>] [--extra-rules <file.json>] [--audit-file <path>] [--days <N>] [--limit <N>] [--json] [--strict]\n",
    );
    return 0;
  }
  if (opts.error) {
    process.stderr.write(`Error: ${opts.error}\n`);
    return 2;
  }

  if (opts.cmd === "status") {
    const st = getGuardrailsStatus(opts.workspace);
    if (opts.json) {
      process.stdout.write(`${JSON.stringify(st, null, 2)}\n`);
    } else {
      process.stdout.write(
        `AGY Guardrails (agy-guardrails@${st.pluginVersion}) — mode: ${st.policy.mode}, passDecision: ${st.policy.passDecision}, rewrite: ${st.policy.rewriteNoisyCommands}\n`,
      );
      for (const w of st.warnings) process.stdout.write(`[WARN] ${w}\n`);
    }
    return 0;
  }

  if (opts.cmd === "stats") {
    const st = getGuardrailsStats({ auditFile: opts.auditFile, days: opts.days, limit: opts.limit });
    if (opts.json) {
      process.stdout.write(`${JSON.stringify(st, null, 2)}\n`);
    } else {
      process.stdout.write(
        `AGY Guardrails Stats (agy-guardrails@${st.pluginVersion}) — events: ${st.totalEvents}, files: ${st.auditFiles.length}, surfaces active: ${Object.keys(st.lastSeenBySurface).join(", ") || "none"}\n`,
      );
      const topRules = Object.entries(st.byRule)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 8);
      if (topRules.length > 0) {
        process.stdout.write(`Rules: ${topRules.map(([k, v]) => `${k}=${v}`).join(", ")}\n`);
      }
      for (const ev of st.recent) {
        process.stdout.write(
          `[${ev.ts}] (${ev.surface}/${ev.mode}) ${ev.tool} -> ${ev.decision} (would:${ev.wouldDecision}) ${ev.ruleId} ${ev.target}\n`,
        );
      }
    }
    return 0;
  }

  let extraRules = [];
  try {
    extraRules = loadExtraRules(opts.extraRulesPath);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }
  const absWs = path.resolve(opts.workspace);
  if (!fs.existsSync(absWs) || !fs.statSync(absWs).isDirectory()) {
    process.stderr.write(`Error: Workspace directory not found: ${absWs}\n`);
    return 2;
  }
  const report = scanWorkspace(absWs, { extraRules });
  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(
      `AGY Guardrails Scan (agy-guardrails@${report.pluginVersion}) — scanned ${report.scannedFiles} file(s), findings: ${report.findingsCount}\n`,
    );
    for (const f of report.findings) {
      process.stdout.write(`[${f.severity}] (${f.ruleId}) ${f.file}:${f.line} — ${f.message}\n`);
    }
  }
  const blockingCount = report.findings.filter((f) => f.severity !== "INFO").length;
  return opts.strict && blockingCount > 0 ? 1 : 0;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  process.exitCode = runCli();
}
