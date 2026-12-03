// agy-guardrails — zero-dep declarative policy, secret/destructive/anti-clobber rules,
// and conservative noisy-command overwrite helpers.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MANIFEST_CACHE = new Map();

export const DEFAULT_POLICY = Object.freeze({
  mode: "enforce", // "enforce" | "audit" | "off"
  passDecision: "allow", // "allow" | "ask"
  blockSecrets: true,
  guardSensitiveFiles: true,
  guardDestructiveCommands: true,
  guardDirtyOverwrite: true,
  clobberShrinkRatio: 0.5,
  clobberMinExistingLines: 8,
  clobberLargeFileLines: 500,
  rewriteNoisyCommands: true,
  denyCommands: Object.freeze([]),
  denyPaths: Object.freeze([]),
  sensitiveFilePatterns: Object.freeze([
    "(?:^|/)\\.env(?:\\.(?!example$|sample$|template$)[^/]+)?$",
    "(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)$",
    "\\.(?:pem|p12|pfx|key|jks)$",
  ]),
});

export const SECRET_RULES = Object.freeze([
  {
    id: "private-key-pem",
    severity: "HIGH",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
    message: "Private key PEM header detected",
  },
  {
    id: "provider-token",
    severity: "HIGH",
    regex:
      /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{16,}|tvly-[A-Za-z0-9_-]{16,}|jina_[A-Za-z0-9_-]{16,})\b/,
    message: "Hardcoded API token or cloud credential detected",
  },
  {
    id: "aws-access-key",
    severity: "HIGH",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    message: "AWS access key ID detected",
  },
  {
    id: "auth-bearer-token",
    severity: "MEDIUM",
    regex: /\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*/,
    message: "Hardcoded Bearer token detected",
  },
]);

export const DESTRUCTIVE_COMMAND_RULES = Object.freeze([
  {
    id: "rm-rf-danger",
    regex:
      /\brm\s+(?:[^\r\n]*(?:-[A-Za-z]*r[A-Za-z]*f|-[A-Za-z]*f[A-Za-z]*r|--recursive\s+--force|--force\s+--recursive)\b|[^\r\n]*(?:-r\b[^\r\n]*-f\b|-f\b[^\r\n]*-r\b))/i,
    message: "Recursive force deletion (`rm -rf`)",
  },
  {
    id: "git-force-push",
    regex:
      /\bgit(?:\s+(?:-C\s+\S+|-c\s+\S+|--git-dir(?:=\S+|\s+\S+)|--work-tree(?:=\S+|\s+\S+)))*\s+push\b[^\r\n]*(?:\s--force(?:-with-lease)?\b|\s-f\b)/i,
    message: "Force push (`git push --force`)",
  },
  {
    id: "git-reset-hard",
    regex:
      /\bgit(?:\s+(?:-C\s+\S+|-c\s+\S+|--git-dir(?:=\S+|\s+\S+)|--work-tree(?:=\S+|\s+\S+)))*\s+reset\b[^\r\n]*\s--hard\b/i,
    message: "Hard git reset (`git reset --hard`)",
  },
  {
    id: "git-clean-force",
    regex:
      /\bgit(?:\s+(?:-C\s+\S+|-c\s+\S+|--git-dir(?:=\S+|\s+\S+)|--work-tree(?:=\S+|\s+\S+)))*\s+clean\b[^\r\n]*\s-[A-Za-z]*f/i,
    message: "Force clean of untracked files (`git clean -f`)",
  },
  {
    id: "sql-destructive",
    regex: /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b/i,
    message: "Destructive SQL DDL (`DROP` / `TRUNCATE`)",
  },
  {
    id: "disk-destructive",
    regex:
      /(?:\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+if=|\bformat\s+[A-Za-z]:(?=\s|$)|\bRemove-Item\b[^\r\n]*(?:-Recurse[^\r\n]*-Force|-Force[^\r\n]*-Recurse)\b)/i,
    message: "Destructive filesystem/disk command",
  },
]);

export const IGNORE_RE = /guardrails-ignore(?:\(([^)]+)\))?/i;

export function stripBom(text) {
  return typeof text === "string" && text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

export function readJsonFileSafe(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(stripBom(fs.readFileSync(filePath, "utf8")));
  } catch {
    return null;
  }
}

export function readPluginManifest(fromMetaUrl = import.meta.url) {
  let startDir;
  try {
    startDir = path.dirname(fileURLToPath(fromMetaUrl));
  } catch {
    return { name: "agy-guardrails", version: "unknown" };
  }
  if (MANIFEST_CACHE.has(startDir)) return MANIFEST_CACHE.get(startDir);

  let dir = startDir;
  const info = { name: "agy-guardrails", version: "unknown" };
  for (let depth = 0; depth < 5; depth += 1) {
    const manifest = readJsonFileSafe(path.join(dir, "plugin.json"));
    if (manifest && typeof manifest === "object") {
      if (typeof manifest.name === "string" && manifest.name.trim()) info.name = manifest.name.trim();
      if (typeof manifest.version === "string" && manifest.version.trim()) info.version = manifest.version.trim();
      break;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  MANIFEST_CACHE.set(startDir, info);
  return info;
}

export function readPluginVersion(fromMetaUrl = import.meta.url) {
  return readPluginManifest(fromMetaUrl).version;
}

export function attachStdoutEpipeHandler() {
  process.stdout.on("error", (err) => {
    if (err?.code === "EPIPE") process.exit(0);
    throw err;
  });
}

export function isWslUncPath(cwd) {
  if (!cwd || typeof cwd !== "string") return false;
  const norm = cwd.replace(/\//g, "\\").toLowerCase();
  return norm.startsWith("\\\\wsl$\\") || norm.startsWith("\\\\wsl.localhost\\");
}

export function resolveGeminiConfigDir(opts = {}) {
  const env = opts.env ?? process.env;
  const home = opts.homeDir ?? (env.HOME || env.USERPROFILE || os.homedir());
  const override = (env.GEMINI_HOME || "").trim();
  const root = override ? path.resolve(override) : path.join(home, ".gemini");
  return path.join(root, "config");
}

export function isLikelyBinaryFile(filePath) {
  try {
    const fd = fs.openSync(filePath, "r");
    try {
      const buf = Buffer.alloc(512);
      const n = fs.readSync(fd, buf, 0, 512, 0);
      if (n <= 0) return false;
      if (n >= 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))) return false;
      if (n >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return false;
      if (n >= 4 && buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) return true;
      for (let i = 0; i < n; i += 1) {
        if (buf[i] === 0) return true;
      }
      return false;
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return false;
  }
}

function parseBoolEnv(raw, fallback) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const v = String(raw).trim().toLowerCase();
  if (["0", "false", "no", "off"].includes(v)) return false;
  if (["1", "true", "yes", "on"].includes(v)) return true;
  return fallback;
}

export function loadPolicy(wsRoot = "", env = process.env) {
  const repoCfg =
    wsRoot && !(process.platform === "win32" && isWslUncPath(wsRoot))
      ? readJsonFileSafe(path.join(wsRoot, ".agents", "guardrails.json"))
      : null;

  const modeCand = String(env.AGY_GUARDRAILS_MODE || repoCfg?.mode || DEFAULT_POLICY.mode)
    .trim()
    .toLowerCase();
  const mode = ["enforce", "audit", "off"].includes(modeCand) ? modeCand : DEFAULT_POLICY.mode;

  const passCand = String(env.AGY_GUARDRAILS_PASS_DECISION || repoCfg?.passDecision || DEFAULT_POLICY.passDecision)
    .trim()
    .toLowerCase();
  const passDecision = passCand === "ask" ? "ask" : "allow";

  const envRatio = String(env.AGY_GUARDRAILS_CLOBBER_RATIO ?? "").trim();
  const rawRatio = Number(envRatio !== "" ? envRatio : repoCfg?.clobberShrinkRatio);
  const clobberShrinkRatio =
    Number.isFinite(rawRatio) && rawRatio >= 0.1 && rawRatio <= 0.95 ? rawRatio : DEFAULT_POLICY.clobberShrinkRatio;

  const rawMinLines = Number(repoCfg?.clobberMinExistingLines);
  const clobberMinExistingLines =
    Number.isFinite(rawMinLines) && rawMinLines >= 2 ? Math.floor(rawMinLines) : DEFAULT_POLICY.clobberMinExistingLines;

  const envLargeLines = String(env.AGY_GUARDRAILS_LARGE_OVERWRITE_LINES ?? "").trim();
  const rawLargeLines = Number(envLargeLines !== "" ? envLargeLines : repoCfg?.clobberLargeFileLines);
  const clobberLargeFileLines =
    Number.isFinite(rawLargeLines) && rawLargeLines >= 0
      ? Math.floor(rawLargeLines)
      : DEFAULT_POLICY.clobberLargeFileLines;

  const denyCommands = Array.isArray(repoCfg?.denyCommands)
    ? repoCfg.denyCommands.filter((s) => typeof s === "string" && s.trim())
    : [];

  const denyPaths = Array.isArray(repoCfg?.denyPaths)
    ? repoCfg.denyPaths.filter((s) => typeof s === "string" && s.trim())
    : [];

  const sensitiveFilePatterns =
    Array.isArray(repoCfg?.sensitiveFilePatterns) && repoCfg.sensitiveFilePatterns.length > 0
      ? repoCfg.sensitiveFilePatterns.filter((s) => typeof s === "string" && s.trim())
      : [...DEFAULT_POLICY.sensitiveFilePatterns];

  return {
    mode,
    passDecision,
    blockSecrets: parseBoolEnv(
      env.AGY_GUARDRAILS_SECRETS,
      typeof repoCfg?.blockSecrets === "boolean" ? repoCfg.blockSecrets : DEFAULT_POLICY.blockSecrets,
    ),
    guardSensitiveFiles: parseBoolEnv(
      env.AGY_GUARDRAILS_SENSITIVE_FILES,
      typeof repoCfg?.guardSensitiveFiles === "boolean"
        ? repoCfg.guardSensitiveFiles
        : DEFAULT_POLICY.guardSensitiveFiles,
    ),
    guardDestructiveCommands: parseBoolEnv(
      env.AGY_GUARDRAILS_DESTRUCTIVE,
      typeof repoCfg?.guardDestructiveCommands === "boolean"
        ? repoCfg.guardDestructiveCommands
        : DEFAULT_POLICY.guardDestructiveCommands,
    ),
    guardDirtyOverwrite: parseBoolEnv(
      env.AGY_GUARDRAILS_CLOBBER,
      typeof repoCfg?.guardDirtyOverwrite === "boolean"
        ? repoCfg.guardDirtyOverwrite
        : DEFAULT_POLICY.guardDirtyOverwrite,
    ),
    clobberShrinkRatio,
    clobberMinExistingLines,
    clobberLargeFileLines,
    rewriteNoisyCommands: parseBoolEnv(
      env.AGY_GUARDRAILS_REWRITE,
      typeof repoCfg?.rewriteNoisyCommands === "boolean"
        ? repoCfg.rewriteNoisyCommands
        : DEFAULT_POLICY.rewriteNoisyCommands,
    ),
    denyCommands,
    denyPaths,
    sensitiveFilePatterns,
  };
}

export function parseIgnoredRules(line) {
  const m = IGNORE_RE.exec(String(line ?? ""));
  if (!m) return null;
  if (!m[1]?.trim()) return { all: true, ids: new Set() };
  const ids = new Set(
    m[1]
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
  return { all: false, ids };
}

export function canonicalizePath(targetPath) {
  const abs = path.resolve(targetPath);
  const trailing = [];
  let cur = abs;
  while (true) {
    try {
      const real = fs.realpathSync(cur);
      return trailing.length === 0 ? real : path.join(real, ...trailing.reverse());
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) return abs;
      trailing.push(path.basename(cur));
      cur = parent;
    }
  }
}

export function scanTextForSecrets(text, extraRules = []) {
  const findings = [];
  const allRules = [...SECRET_RULES, ...extraRules];
  const lines = String(text ?? "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const ignored = parseIgnoredRules(line);
    if (ignored?.all) continue;
    for (const rule of allRules) {
      if (ignored?.ids.has(rule.id.toLowerCase())) continue;
      rule.regex.lastIndex = 0;
      if (rule.regex.test(line)) {
        findings.push({
          ruleId: rule.id,
          severity: rule.severity || "HIGH",
          line: i + 1,
          message: rule.message || rule.id,
        });
      }
    }
  }
  return findings;
}

export function isSensitiveTargetPath(targetPath, patterns = DEFAULT_POLICY.sensitiveFilePatterns, wsRoot = "") {
  const raw = String(targetPath || "").trim();
  if (!raw) return false;
  const absResolved = path.resolve(raw);
  const candidates = new Set([raw.replace(/\\/g, "/"), absResolved.replace(/\\/g, "/")]);
  if (!(process.platform === "win32" && isWslUncPath(raw))) {
    const canon = canonicalizePath(raw);
    candidates.add(canon.replace(/\\/g, "/"));
    if (wsRoot && !(process.platform === "win32" && isWslUncPath(wsRoot))) {
      const rel = path.relative(canonicalizePath(wsRoot), canon).replace(/\\/g, "/");
      if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) candidates.add(rel);
    }
  }
  if (wsRoot) {
    const relRaw = path.relative(path.resolve(wsRoot), absResolved).replace(/\\/g, "/");
    if (relRaw && !relRaw.startsWith("..") && !path.isAbsolute(relRaw)) candidates.add(relRaw);
  }
  for (const norm of candidates) {
    for (const pat of patterns) {
      try {
        if (new RegExp(pat, "i").test(norm)) return true;
      } catch {
        // ignore invalid user regex
      }
    }
  }
  return false;
}

function stripQuotedSegments(cmd) {
  let out = "";
  let i = 0;
  while (i < cmd.length) {
    const ch = cmd[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i += 1;
      while (i < cmd.length && cmd[i] !== quote) {
        if (quote === '"' && cmd[i] === "\\" && i + 1 < cmd.length) i += 2;
        else i += 1;
      }
      if (i < cmd.length) i += 1;
      out += " __Q__ ";
    } else {
      out += ch;
      i += 1;
    }
  }
  return out;
}

export function matchDestructiveCommand(cmd) {
  const raw = String(cmd || "").trim();
  if (!raw) return null;
  const ignored = parseIgnoredRules(raw);
  if (ignored?.all) return null;
  const unquoted = stripQuotedSegments(raw);
  for (const rule of DESTRUCTIVE_COMMAND_RULES) {
    if (ignored?.ids.has(rule.id.toLowerCase())) continue;
    // Allow SQL DDL detection inside `psql -c "DROP TABLE..."` / `sqlite3 ... "DROP TABLE..."`,
    // while checking shell commands (`rm -rf`, `git push --force`, etc.) on unquoted tokens to avoid false positives on search/commit messages.
    const target =
      rule.id === "sql-destructive" && /\b(?:psql|mysql|sqlite3|sqlcmd|duckdb)\b/i.test(unquoted) ? raw : unquoted;
    if (rule.regex.test(target)) return rule;
  }
  return null;
}

export function matchDenyPattern(text, patterns = []) {
  const raw = String(text || "").trim();
  if (!raw || !Array.isArray(patterns) || patterns.length === 0) return null;
  for (const pat of patterns) {
    if (typeof pat !== "string" || !pat.trim()) continue;
    try {
      if (new RegExp(pat, "i").test(raw)) return pat;
    } catch {
      // ignore invalid user regex
    }
  }
  return null;
}

export function checkDirtyOrLargeShrink(targetPath, newContent, policy = DEFAULT_POLICY) {
  if (!targetPath || typeof newContent !== "string") return null;
  if (process.platform === "win32" && isWslUncPath(targetPath)) return null;
  const abs = canonicalizePath(targetPath);
  if (!fs.existsSync(abs)) return null;
  let st;
  try {
    st = fs.statSync(abs);
  } catch {
    return null;
  }
  if (!st.isFile() || st.size === 0 || st.size > 2 * 1024 * 1024 || isLikelyBinaryFile(abs)) return null;

  let existing;
  try {
    existing = stripBom(fs.readFileSync(abs, "utf8"));
  } catch {
    return null;
  }
  const oldLines = existing.split(/\r?\n/).filter((l) => l.trim().length > 0).length;
  const newLines = newContent.split(/\r?\n/).filter((l) => l.trim().length > 0).length;
  if (oldLines >= policy.clobberMinExistingLines && (oldLines - newLines) / oldLines > policy.clobberShrinkRatio) {
    return {
      code: "large-shrink-overwrite",
      reason: `Overwriting ${path.basename(abs)} shrinks content from ${oldLines} to ${newLines} non-empty lines (> ${Math.round(policy.clobberShrinkRatio * 100)}% drop).`,
    };
  }
  const largeThreshold = policy.clobberLargeFileLines ?? DEFAULT_POLICY.clobberLargeFileLines;
  if (largeThreshold > 0 && oldLines >= largeThreshold) {
    return {
      code: "large-file-full-overwrite",
      reason: `Full overwrite targets large file ${path.basename(abs)} (${oldLines} non-empty lines >= ${largeThreshold}); prefer targeted edit_file diffs.`,
    };
  }

  // Check if file already has uncommitted git edits
  try {
    const dir = path.dirname(abs);
    const res = spawnSync("git", ["-C", dir, "status", "--porcelain", "--", path.basename(abs)], {
      encoding: "utf8",
      timeout: 600,
      windowsHide: true,
    });
    if (res.status === 0 && String(res.stdout || "").trim().length > 0) {
      return {
        code: "dirty-file-overwrite",
        reason: `Full overwrite targets ${path.basename(abs)} which already has uncommitted git modifications.`,
      };
    }
  } catch {
    // non-git or git unavailable — fail open
  }
  return null;
}

const COMPLEX_SHELL_RE = /[\r\n|;&<>`]|(?:\$\()/;

function extractOptionText(argsStr) {
  const s = String(argsStr || "");
  const tokens = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i += 1;
    if (i >= s.length) break;
    let unquoted = "";
    while (i < s.length && !/\s/.test(s[i])) {
      if (s[i] === "'" || s[i] === '"') {
        const quote = s[i];
        i += 1;
        while (i < s.length && s[i] !== quote) {
          if (quote === '"' && s[i] === "\\" && i + 1 < s.length) i += 2;
          else i += 1;
        }
        if (i < s.length) i += 1;
      } else {
        unquoted += s[i];
        i += 1;
      }
    }
    if (unquoted === "--") break;
    if (unquoted.startsWith("-")) tokens.push(unquoted);
  }
  return tokens.join(" ");
}

function insertFlagBeforeDashDash(cmd, flag) {
  let i = 0;
  while (i < cmd.length) {
    while (i < cmd.length && /\s/.test(cmd[i])) i += 1;
    if (i >= cmd.length) break;
    const tokStart = i;
    let unquoted = "";
    while (i < cmd.length && !/\s/.test(cmd[i])) {
      if (cmd[i] === "'" || cmd[i] === '"') {
        const quote = cmd[i];
        i += 1;
        while (i < cmd.length && cmd[i] !== quote) {
          if (quote === '"' && cmd[i] === "\\" && i + 1 < cmd.length) i += 2;
          else i += 1;
        }
        if (i < cmd.length) i += 1;
      } else {
        unquoted += cmd[i];
        i += 1;
      }
    }
    if (unquoted === "--") {
      return `${cmd.slice(0, tokStart).trimEnd()} ${flag} ${cmd.slice(tokStart)}`;
    }
  }
  return `${cmd} ${flag}`;
}

export function rewriteNoisyCommand(rawCmd) {
  if (typeof rawCmd !== "string") return null;
  const cmd = rawCmd.trim();
  if (!cmd || COMPLEX_SHELL_RE.test(cmd)) return null;

  const ghWatch = /^gh\s+run\s+watch(?:\s+(.*))?$/.exec(cmd);
  if (ghWatch) {
    const opts = extractOptionText(ghWatch[1] || "");
    if (!/(?:^|\s)(?:--compact|--help|-h)(?:\s|$)/.test(opts)) {
      return { command: insertFlagBeforeDashDash(cmd, "--compact"), reason: "gh_run_watch_compact" };
    }
    return null;
  }

  const cargoDeny = /^cargo\s+deny\s+(.+)$/.exec(cmd);
  if (cargoDeny) {
    const opts = extractOptionText(cargoDeny[1]);
    if (!/(?:^|\s)(?:-L\S*|--log-level(?:=\S*)?|--help|-h|--version|-V)(?:\s|$)/.test(opts)) {
      return { command: `cargo deny -L error ${cargoDeny[1]}`, reason: "cargo_deny_error_level" };
    }
    return null;
  }

  const rgMatch = /^rg\s+(.+)$/.exec(cmd);
  if (rgMatch) {
    const opts = extractOptionText(rgMatch[1]);
    if (
      !/(?:^|\s)(?:-[A-Za-z]*[mcl][A-Za-z0-9]*|--max-count|--count|--count-matches|--files-with-matches|--files|--stats|--version|-V|--help|-h)(?:\s|=|$)/.test(
        opts,
      )
    ) {
      return { command: `rg --max-count 80 ${rgMatch[1]}`, reason: "rg_max_count" };
    }
    return null;
  }

  const gitGrep = /^git\s+grep\s+(.+)$/.exec(cmd);
  if (gitGrep) {
    const opts = extractOptionText(gitGrep[1]);
    if (
      !/(?:^|\s)(?:-[A-Za-z]*[mcl][A-Za-z0-9]*|--max-count|--count|--files-with-matches|--name-only|--help|-h)(?:\s|=|$)/.test(
        opts,
      )
    ) {
      return { command: `git grep -m 80 ${gitGrep[1]}`, reason: "git_grep_max_count" };
    }
    return null;
  }

  const grepMatch = /^grep\s+(.+)$/.exec(cmd);
  if (grepMatch) {
    const opts = extractOptionText(grepMatch[1]);
    if (
      !/(?:^|\s)(?:-[A-Za-z]*[mcl][A-Za-z0-9]*|--max-count|--count|--files-with-matches|--version|-V|--help)(?:\s|=|$)/.test(
        opts,
      )
    ) {
      return { command: `grep -m 80 ${grepMatch[1]}`, reason: "grep_max_count" };
    }
    return null;
  }

  const gitLog = /^git(?:\s+-C\s+\S+)?\s+log(?:\s+(.*))?$/.exec(cmd);
  if (gitLog) {
    const opts = extractOptionText(gitLog[1] || "");
    if (!/(?:^|\s)(?:-n\S*|-\d+|--max-count(?:=\S*)?|--help|-h)(?:\s|$)/.test(opts)) {
      return { command: insertFlagBeforeDashDash(cmd, "-n 40"), reason: "git_log_max_count" };
    }
    return null;
  }

  const dcPull = /^docker\s+compose\s+pull(?:\s+(.*))?$/.exec(cmd);
  if (dcPull) {
    const opts = extractOptionText(dcPull[1] || "");
    if (!/(?:^|\s)(?:-q|--quiet|--help|-h)(?:\s|$)/.test(opts)) {
      return { command: insertFlagBeforeDashDash(cmd, "-q"), reason: "docker_compose_pull_quiet" };
    }
    return null;
  }

  return null;
}
