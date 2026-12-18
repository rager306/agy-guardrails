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
  profile: "standard", // "minimal" | "standard" | "strict"
  passDecision: "allow", // "allow" | "ask"
  blockSecrets: true,
  guardSensitiveFiles: true,
  guardConfigTampering: true,
  guardDestructiveCommands: true,
  guardGitHookBypass: true,
  guardDirtyOverwrite: true,
  clobberShrinkRatio: 0.5,
  clobberMinExistingLines: 8,
  clobberLargeFileLines: 500,
  rewriteNoisyCommands: true,
  disabledRules: Object.freeze([]),
  denyCommands: Object.freeze([]),
  denyPaths: Object.freeze([]),
  sensitiveFilePatterns: Object.freeze([
    "(?:^|/)\\.env(?:\\.(?!example$|sample$|template$)[^/]+)?$",
    "(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)$",
    "\\.(?:pem|p12|pfx|key|jks)$",
  ]),
});

export const PROTECTED_CONFIG_FILES = new Set([
  ".eslintrc",
  ".eslintrc.js",
  ".eslintrc.cjs",
  ".eslintrc.json",
  ".eslintrc.yml",
  ".eslintrc.yaml",
  "eslint.config.js",
  "eslint.config.mjs",
  "eslint.config.cjs",
  "eslint.config.ts",
  "eslint.config.mts",
  "eslint.config.cts",
  ".prettierrc",
  ".prettierrc.js",
  ".prettierrc.cjs",
  ".prettierrc.json",
  ".prettierrc.yml",
  ".prettierrc.yaml",
  "prettier.config.js",
  "prettier.config.cjs",
  "prettier.config.mjs",
  "biome.json",
  "biome.jsonc",
  ".biome.json",
  ".biome.jsonc",
  ".ruff.toml",
  "ruff.toml",
  ".shellcheckrc",
  ".stylelintrc",
  ".stylelintrc.json",
  ".stylelintrc.yml",
  ".stylelintrc.yaml",
  ".stylelintrc.js",
]);

const PROFILE_PRESETS = Object.freeze({
  minimal: Object.freeze({
    blockSecrets: true,
    guardSensitiveFiles: false,
    guardConfigTampering: false,
    guardDestructiveCommands: true,
    guardGitHookBypass: true,
    guardDirtyOverwrite: false,
    rewriteNoisyCommands: false,
  }),
  standard: Object.freeze({
    blockSecrets: true,
    guardSensitiveFiles: true,
    guardConfigTampering: true,
    guardDestructiveCommands: true,
    guardGitHookBypass: true,
    guardDirtyOverwrite: true,
    rewriteNoisyCommands: true,
  }),
  strict: Object.freeze({
    blockSecrets: true,
    guardSensitiveFiles: true,
    guardConfigTampering: true,
    guardDestructiveCommands: true,
    guardGitHookBypass: true,
    guardDirtyOverwrite: true,
    rewriteNoisyCommands: true,
  }),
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

export const DEFAULT_MAX_STDIN_BYTES = 2 * 1024 * 1024;

export function readBoundedStdinAsync(maxBytes = DEFAULT_MAX_STDIN_BYTES) {
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve(chunks.length > 0 ? stripBom(Buffer.concat(chunks).toString("utf8")) : "");
    };
    try {
      process.stdin.on("data", (chunk) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
        if (total + buf.length >= maxBytes) {
          const remain = maxBytes - total;
          if (remain > 0) chunks.push(buf.subarray(0, remain));
          total = maxBytes;
          try {
            process.stdin.pause();
            process.stdin.destroy();
          } catch {}
          finish();
          return;
        }
        chunks.push(buf);
        total += buf.length;
      });
      process.stdin.once("end", finish);
      process.stdin.once("error", finish);
      process.stdin.resume();
    } catch {
      finish();
    }
  });
}

export function installHookWatchdog(deadlineMs = 4_500) {
  const startPpid = process.ppid;
  let fallbackObj = { decision: "allow" };
  const hardTimer = setTimeout(
    () => {
      try {
        process.stdout.write(`${JSON.stringify(fallbackObj)}\n`);
      } catch {}
      process.exit(0);
    },
    Math.max(500, deadlineMs),
  );
  hardTimer.unref?.();

  let pollTimer = null;
  if (Number.isInteger(startPpid) && startPpid > 1) {
    pollTimer = setInterval(() => {
      if (process.ppid !== startPpid) process.exit(0);
      try {
        process.kill(startPpid, 0);
      } catch (err) {
        if (err?.code !== "EPERM") process.exit(0);
      }
    }, 2_000);
    pollTimer.unref?.();
  }

  const stop = () => {
    clearTimeout(hardTimer);
    if (pollTimer) clearInterval(pollTimer);
  };
  stop.setFallback = (next) => {
    if (next && typeof next === "object" && typeof next.decision === "string") {
      fallbackObj = next;
    }
  };
  return stop;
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

export function resolveGeminiRootDir(opts = {}) {
  const env = opts.env ?? process.env;
  const home = opts.homeDir ?? (env.HOME || env.USERPROFILE || os.homedir());
  const override = (env.GEMINI_HOME || "").trim();
  return override ? path.resolve(override) : path.join(home, ".gemini");
}

export function resolveGeminiConfigDir(opts = {}) {
  return path.join(resolveGeminiRootDir(opts), "config");
}

const VALID_DECISION_ENV_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const MAX_ENV_FILE_BYTES = 64 * 1024;

function resolveHomeFilePath(rawPath, homeDir) {
  if (typeof rawPath !== "string") return null;
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.includes("\0") || trimmed === "~") return null;
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    if (!homeDir) return null;
    return path.resolve(homeDir, trimmed.slice(2));
  }
  if (!path.isAbsolute(trimmed)) return null;
  return path.resolve(trimmed);
}

function parseEnvFileValue(rawVal) {
  const trimmed = rawVal.trim();
  if (!trimmed || trimmed.startsWith("#")) return "";
  if (trimmed.startsWith("'")) {
    const end = trimmed.indexOf("'", 1);
    return end >= 1 ? trimmed.slice(1, end).trim() : trimmed.slice(1).trim();
  }
  if (trimmed.startsWith('"')) {
    let out = "";
    let escaped = false;
    for (let i = 1; i < trimmed.length; i += 1) {
      const ch = trimmed[i];
      if (escaped) {
        out += ch;
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        break;
      } else {
        out += ch;
      }
    }
    return out.trim();
  }
  return trimmed.replace(/\s+#.*$/, "").trim();
}

export function readEnvVarFromFile(rawPath, varName, homeDir) {
  if (typeof rawPath !== "string" || !rawPath.trim()) {
    return { value: "", path: null, status: "unset", mode: null };
  }
  const resolved = resolveHomeFilePath(rawPath, homeDir);
  if (!resolved) {
    return { value: "", path: null, status: "invalid_path", mode: null };
  }
  let st;
  try {
    st = fs.statSync(resolved);
  } catch (err) {
    return {
      value: "",
      path: resolved,
      status: err?.code === "ENOENT" ? "missing" : "unreadable",
      mode: null,
    };
  }
  if (!st.isFile() || st.size > MAX_ENV_FILE_BYTES) {
    return { value: "", path: resolved, status: "unreadable", mode: st.mode };
  }
  let text;
  try {
    text = stripBom(fs.readFileSync(resolved, "utf8"));
  } catch {
    return { value: "", path: resolved, status: "unreadable", mode: st.mode };
  }
  let found = "";
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!m || m[1] !== varName) continue;
    found = parseEnvFileValue(m[2]);
  }
  return {
    value: found,
    path: resolved,
    status: found ? "loaded" : "not_found_in_file",
    mode: st.mode,
  };
}

/**
 * Load non-secret shared Decision API config from `<GEMINI_HOME>/config/decision.json`
 * (falling back to `~/.omp/agent/decision.json`). Refuses literal `apiKey` fields;
 * secrets are read from `env[apiKeyEnv]` with optional fallback to `apiKeyEnvFile`
 * (an absolute or `~/...` env file declared only in user-global config).
 * @param {{ env?: NodeJS.ProcessEnv, homeDir?: string }} [opts]
 */
export function loadSharedDecisionConfig(opts = {}) {
  const env = opts.env ?? process.env;
  const home = opts.homeDir ?? (env.HOME || env.USERPROFILE || os.homedir());
  const geminiConfig = resolveGeminiConfigDir({ env, homeDir: home });
  const ompAgentDir =
    (env.PI_CODING_AGENT_DIR || "").trim() ||
    ((env.PI_CONFIG_DIR || "").trim()
      ? path.join(env.PI_CONFIG_DIR.trim(), "agent")
      : path.join(home, ".omp", "agent"));

  const geminiPath = path.join(geminiConfig, "decision.json");
  const ompPath = path.join(path.resolve(ompAgentDir), "decision.json");
  let sourcePath = null;
  let raw = readJsonFileSafe(geminiPath);
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    sourcePath = geminiPath;
  } else {
    raw = readJsonFileSafe(ompPath);
    if (raw && typeof raw === "object" && !Array.isArray(raw)) {
      sourcePath = ompPath;
    } else {
      raw = null;
    }
  }

  const literalApiKeyIgnored = Boolean(raw && ("apiKey" in raw || "api_key" in raw));
  const rawEnvName = typeof raw?.apiKeyEnv === "string" ? raw.apiKeyEnv.trim() : "";
  const apiKeyEnv = VALID_DECISION_ENV_NAME_RE.test(rawEnvName) ? rawEnvName : "GEMINI_API_KEY";
  const rawApiKeyEnvFile = typeof raw?.apiKeyEnvFile === "string" ? raw.apiKeyEnvFile.trim() : "";
  const envApiKey = typeof env?.[apiKeyEnv] === "string" ? env[apiKeyEnv].trim() : "";

  let apiKey = envApiKey;
  let apiKeySource = envApiKey ? "env" : "none";
  let apiKeyEnvFile = rawApiKeyEnvFile ? resolveHomeFilePath(rawApiKeyEnvFile, home) : null;
  let apiKeyEnvFileStatus = rawApiKeyEnvFile ? (apiKeyEnvFile ? "skipped" : "invalid_path") : "unset";
  if (!apiKey && rawApiKeyEnvFile) {
    const fileRes = readEnvVarFromFile(rawApiKeyEnvFile, apiKeyEnv, home);
    apiKeyEnvFile = fileRes.path;
    apiKeyEnvFileStatus = fileRes.status;
    if (fileRes.value) {
      apiKey = fileRes.value;
      apiKeySource = "env_file";
    }
  }

  const envModel = String(env?.AGY_DECISION_MODEL || env?.GEMINI_DECISION_MODEL || "").trim();
  const cfgModel = typeof raw?.model === "string" ? raw.model.trim() : "";
  const model = envModel || cfgModel || "gemini-decision-2";

  const rawTimeout = Number(raw?.timeoutMs);
  const timeoutMs =
    Number.isFinite(rawTimeout) && rawTimeout >= 300 && rawTimeout <= 30_000 ? Math.floor(rawTimeout) : null;

  return {
    sourcePath,
    enabled: typeof raw?.enabled === "boolean" ? raw.enabled : undefined,
    model,
    apiKeyEnv,
    rawApiKeyEnvFile,
    apiKeyEnvFile,
    apiKeyEnvFileStatus,
    apiKeySource,
    apiKey,
    hasApiKey: apiKey.length > 0,
    timeoutMs,
    literalApiKeyIgnored,
    guardrailsGrayZone:
      raw?.guardrailsGrayZone && typeof raw.guardrailsGrayZone === "object" ? raw.guardrailsGrayZone : {},
  };
}

export const DEFAULT_AUDIT_MAX_BYTES = 512 * 1024;
export const DEFAULT_AUDIT_KEEP_LINES = 1_500;
export const DEFAULT_LAST_SEEN_INTERVAL_MS = 60_000;

export function resolveAuditLogPath(env = process.env) {
  const raw = String(env?.AGY_GUARDRAILS_AUDIT_LOG ?? "").trim();
  if (raw) {
    const low = raw.toLowerCase();
    if (["0", "false", "no", "off"].includes(low)) return "";
    if (!["1", "true", "yes", "on"].includes(low)) return path.resolve(raw);
  }
  const pluginData = String(env?.PLUGIN_DATA ?? "").trim();
  if (pluginData) return path.join(pluginData, "audit.jsonl");
  return "";
}

export function resolveDefaultAuditPaths(opts = {}) {
  if (opts.auditFile) {
    const resolved = path.resolve(opts.auditFile);
    return [{ surface: "custom", path: resolved, lastSeenPath: path.join(path.dirname(resolved), "last-seen.json") }];
  }
  const env = opts.env ?? process.env;
  const geminiRoot = resolveGeminiRootDir({ env, homeDir: opts.homeDir });
  const candidates = [];
  const seen = new Set();
  const push = (surface, filePath) => {
    if (!filePath) return;
    const abs = path.resolve(filePath);
    const key = process.platform === "win32" ? abs.toLowerCase() : abs;
    if (seen.has(key)) return;
    seen.add(key);
    candidates.push({ surface, path: abs, lastSeenPath: path.join(path.dirname(abs), "last-seen.json") });
  };

  push("cli", path.join(geminiRoot, "antigravity-cli", "plugin_data", "agy-guardrails", "audit.jsonl"));
  push("app", path.join(geminiRoot, "antigravity", "plugin_data", "agy-guardrails", "audit.jsonl"));
  push("ide", path.join(geminiRoot, "antigravity-ide", "plugin_data", "agy-guardrails", "audit.jsonl"));
  const envPath = resolveAuditLogPath(env);
  if (envPath) push("env", envPath);
  return candidates;
}

export function redactSnippetForAudit(text, maxChars = 72) {
  let out = String(text ?? "");
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    "[REDACTED_PEM]",
  );
  out = out.replace(
    /\b(?:gh[pousr]_|github_pat_|sk-(?:proj-|ant-|live-|test-)?|sk_(?:live|test)_|AIza|AKIA|ASIA|xox[baprs]-|tvly-|jina_)[A-Za-z0-9_-]{8,}\b/g,
    "[REDACTED]",
  );
  out = out.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]{12,}=*/gi, "$1 [REDACTED]");
  out = out.replace(/(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, "$1[REDACTED]@");
  out = out.replace(
    /\b([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD))\s*([:=])\s*["']?([^\s"',;]+)["']?/gi,
    "$1$2[REDACTED]",
  );
  out = out.replace(/\s+/g, " ").trim();
  if (out.length <= maxChars) return out;
  return `${out.slice(0, Math.max(8, maxChars - 3))}...`;
}

export function appendAuditEvent(auditPath, event, opts = {}) {
  if (!auditPath || !event || typeof event !== "object") return false;
  const maxBytes = Number.isFinite(opts.maxBytes) ? Math.max(1024, opts.maxBytes) : DEFAULT_AUDIT_MAX_BYTES;
  const keepLines = Number.isFinite(opts.keepLines)
    ? Math.max(10, Math.floor(opts.keepLines))
    : DEFAULT_AUDIT_KEEP_LINES;
  try {
    const dir = path.dirname(auditPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.appendFileSync(auditPath, `${JSON.stringify(event)}\n`, { encoding: "utf8", mode: 0o600 });
    const st = fs.statSync(auditPath);
    if (st.size > maxBytes) {
      const lines = stripBom(fs.readFileSync(auditPath, "utf8"))
        .split(/\r?\n/)
        .filter((l) => l.trim().length > 0);
      const trimmed = lines.slice(-keepLines);
      const nonce = Math.random().toString(16).slice(2, 10);
      const tmpPath = `${auditPath}.${process.pid}.${Date.now()}.${nonce}.tmp`;
      fs.writeFileSync(tmpPath, `${trimmed.join("\n")}\n`, { encoding: "utf8", mode: 0o600 });
      try {
        fs.renameSync(tmpPath, auditPath);
      } catch {
        try {
          fs.unlinkSync(tmpPath);
        } catch {}
      }
    }
    return true;
  } catch {
    return false;
  }
}

export function touchLastSeen(auditPath, meta, opts = {}) {
  if (!auditPath) return false;
  const minIntervalMs = Number.isFinite(opts.minIntervalMs)
    ? Math.max(0, opts.minIntervalMs)
    : DEFAULT_LAST_SEEN_INTERVAL_MS;
  const nowMs = typeof opts.nowMs === "function" ? opts.nowMs() : Date.now();
  const dir = path.dirname(auditPath);
  const markerPath = path.join(dir, "last-seen.json");
  try {
    if (minIntervalMs > 0 && fs.existsSync(markerPath)) {
      const st = fs.statSync(markerPath);
      if (nowMs - st.mtimeMs < minIntervalMs) return false;
    }
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const nonce = Math.random().toString(16).slice(2, 10);
    const tmpPath = `${markerPath}.${process.pid}.${nowMs}.${nonce}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(meta)}\n`, { encoding: "utf8", mode: 0o600 });
    try {
      fs.renameSync(tmpPath, markerPath);
    } catch {
      try {
        fs.unlinkSync(tmpPath);
      } catch {}
      return false;
    }
    return true;
  } catch {
    return false;
  }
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

  const profileCand = String(env.AGY_GUARDRAILS_PROFILE || repoCfg?.profile || DEFAULT_POLICY.profile)
    .trim()
    .toLowerCase();
  const profile = ["minimal", "standard", "strict"].includes(profileCand) ? profileCand : DEFAULT_POLICY.profile;
  const preset = PROFILE_PRESETS[profile];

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

  const disabledSet = new Set();
  if (Array.isArray(repoCfg?.disabledRules)) {
    for (const r of repoCfg.disabledRules) {
      if (typeof r === "string" && r.trim()) disabledSet.add(r.trim().toLowerCase());
    }
  }
  if (typeof env.AGY_GUARDRAILS_DISABLED_RULES === "string" && env.AGY_GUARDRAILS_DISABLED_RULES.trim()) {
    for (const r of env.AGY_GUARDRAILS_DISABLED_RULES.split(",")) {
      if (r.trim()) disabledSet.add(r.trim().toLowerCase());
    }
  }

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
    profile,
    passDecision,
    blockSecrets: parseBoolEnv(
      env.AGY_GUARDRAILS_SECRETS,
      typeof repoCfg?.blockSecrets === "boolean" ? repoCfg.blockSecrets : preset.blockSecrets,
    ),
    guardSensitiveFiles: parseBoolEnv(
      env.AGY_GUARDRAILS_SENSITIVE_FILES,
      typeof repoCfg?.guardSensitiveFiles === "boolean" ? repoCfg.guardSensitiveFiles : preset.guardSensitiveFiles,
    ),
    guardConfigTampering: parseBoolEnv(
      env.AGY_GUARDRAILS_CONFIG_PROTECTION,
      typeof repoCfg?.guardConfigTampering === "boolean" ? repoCfg.guardConfigTampering : preset.guardConfigTampering,
    ),
    guardDestructiveCommands: parseBoolEnv(
      env.AGY_GUARDRAILS_DESTRUCTIVE,
      typeof repoCfg?.guardDestructiveCommands === "boolean"
        ? repoCfg.guardDestructiveCommands
        : preset.guardDestructiveCommands,
    ),
    guardGitHookBypass: parseBoolEnv(
      env.AGY_GUARDRAILS_NO_VERIFY,
      typeof repoCfg?.guardGitHookBypass === "boolean" ? repoCfg.guardGitHookBypass : preset.guardGitHookBypass,
    ),
    guardDirtyOverwrite: parseBoolEnv(
      env.AGY_GUARDRAILS_CLOBBER,
      typeof repoCfg?.guardDirtyOverwrite === "boolean" ? repoCfg.guardDirtyOverwrite : preset.guardDirtyOverwrite,
    ),
    clobberShrinkRatio,
    clobberMinExistingLines,
    clobberLargeFileLines,
    rewriteNoisyCommands: parseBoolEnv(
      env.AGY_GUARDRAILS_REWRITE,
      typeof repoCfg?.rewriteNoisyCommands === "boolean" ? repoCfg.rewriteNoisyCommands : preset.rewriteNoisyCommands,
    ),
    disabledRules: [...disabledSet],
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

export function isProtectedConfigModification(targetPath) {
  const raw = String(targetPath || "").trim();
  if (!raw) return false;
  if (process.platform === "win32" && isWslUncPath(raw)) return false;
  const abs = canonicalizePath(raw);
  const base = path.basename(abs).toLowerCase();
  if (!PROTECTED_CONFIG_FILES.has(base)) return false;
  try {
    return fs.existsSync(abs) && fs.statSync(abs).isFile();
  } catch {
    return false;
  }
}

const PASSIVE_HEREDOC_CMD_RE = /^(?:(?:command|builtin|env)\s+)?(?:(?:\.\/|\/(?:[\w.+-]+\/)*)?(?:cat|tee))(?=\s|[<>])/;
const HEREDOC_OP_RE = /^<<(-?)\s*(?:'([A-Za-z_][A-Za-z0-9_]*)'|"([A-Za-z_][A-Za-z0-9_]*)"|([A-Za-z_][A-Za-z0-9_]*))/;

/**
 * Find a single unquoted `<<` operator in a shell header line.
 * Returns -1 (fail closed) on line continuations (`\`), comments (`#`),
 * unclosed quotes, quoted `<<`, or multiple `<<` operators.
 */
function findUniqueUnquotedHeredocIndex(line) {
  if (line.endsWith("\\") || line.includes("#")) return -1;
  let quote = null;
  let foundIdx = -1;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && i + 1 < line.length) {
        i += 1;
        continue;
      }
      if (ch === '"') quote = null;
      continue;
    }
    if (ch === "\\" && i + 1 < line.length) {
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "<" && line[i + 1] === "<") {
      if (foundIdx !== -1) return -1;
      foundIdx = i;
      i += 1;
    }
  }
  return quote === null ? foundIdx : -1;
}

/**
 * Strip body lines of proven-passive heredocs (`cat`/`tee` without control
 * operators, line continuations, comments, or command substitutions) so
 * documentation/test payloads containing example destructive commands do not
 * trigger false positives. Fails closed (retains body) on any ambiguous or
 * executable heredoc (`bash <<`, `sh <<`, piped/chained commands, or unquoted
 * bodies with `$(` / backticks).
 */
export function stripPassiveHeredocs(cmd) {
  const raw = String(cmd ?? "");
  if (!raw.includes("<<") || !raw.includes("\n")) return raw;
  const lines = raw.split(/\r?\n/);
  const kept = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();
    kept.push(line);
    if (!/[;&|()`]/.test(trimmed) && !trimmed.includes("$(") && PASSIVE_HEREDOC_CMD_RE.test(trimmed)) {
      const opIdx = findUniqueUnquotedHeredocIndex(trimmed);
      const m = opIdx >= 0 ? HEREDOC_OP_RE.exec(trimmed.slice(opIdx)) : null;
      if (m) {
        const stripTabs = m[1] === "-";
        const quoted = Boolean(m[2] || m[3]);
        const delimiter = m[2] || m[3] || m[4];
        const body = [];
        let endIdx = -1;
        for (let j = i + 1; j < lines.length; j += 1) {
          const check = stripTabs ? lines[j].replace(/^\t+/, "") : lines[j];
          if (check === delimiter) {
            endIdx = j;
            break;
          }
          body.push(lines[j]);
        }
        const bodyStr = body.join("\n");
        const hasExpansion = !quoted && (bodyStr.includes("$(") || bodyStr.includes("`"));
        if (endIdx > i && !hasExpansion) {
          kept.push(lines[endIdx]);
          i = endIdx + 1;
          continue;
        }
      }
    }
    i += 1;
  }
  return kept.join("\n");
}

function stripQuotedSegments(cmd) {
  let out = "";
  let i = 0;
  while (i < cmd.length) {
    const ch = cmd[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      const attachedLeft = out.length > 0 && /[=\-A-Za-z0-9_./]/.test(out[out.length - 1]);
      i += 1;
      while (i < cmd.length && cmd[i] !== quote) {
        if (quote === '"' && cmd[i] === "\\" && i + 1 < cmd.length) i += 2;
        else i += 1;
      }
      if (i < cmd.length) i += 1;
      out += attachedLeft ? "__Q__ " : " __Q__ ";
    } else {
      out += ch;
      i += 1;
    }
  }
  return out;
}

const GIT_PREFIX_RE =
  "(?:\\s+(?:--no-pager|-C(?:\\s+\\S+|\\S+)|-c(?:\\s+\\S+|\\S+)|--git-dir(?:=\\S+|\\s+\\S+)|--work-tree(?:=\\S+|\\s+\\S+)))*";
const GIT_NO_VERIFY_RE = new RegExp(
  `\\bgit${GIT_PREFIX_RE}\\s+(?:(?:commit|push)\\b[^\\r\\n;&|]*\\s--no-verify\\b|commit\\b[^\\r\\n;&|]*\\s-[A-Za-z]*n[A-Za-z]*(?=\\s|$))`,
  "i",
);
const GIT_HOOKS_PATH_RE = /\bgit\b[^\r\n;&|]*\s-c\s*(?:__Q__|["']?core\.hookspath\s*=)/i;
const GIT_HOOKS_PATH_RAW_RE = /\bgit\b[^\r\n;&|]*\s-c\s*["']?core\.hookspath\s*=/i;

export function matchGitHookBypass(cmd) {
  const raw = String(cmd || "").trim();
  if (!raw) return null;
  const ignored = parseIgnoredRules(raw);
  if (ignored?.all || ignored?.ids.has("git-hook-bypass")) return null;
  const active = stripPassiveHeredocs(raw);
  const unquoted = stripQuotedSegments(active);
  if (GIT_NO_VERIFY_RE.test(unquoted)) {
    return {
      id: "git-hook-bypass",
      message: "Git hook bypass flag (`--no-verify` / `git commit -n`)",
    };
  }
  if (GIT_HOOKS_PATH_RE.test(unquoted) && GIT_HOOKS_PATH_RAW_RE.test(active)) {
    return {
      id: "git-hook-bypass",
      message: "Git hook override (`-c core.hooksPath=...`)",
    };
  }
  return null;
}

export function matchDestructiveCommand(cmd) {
  const raw = String(cmd || "").trim();
  if (!raw) return null;
  const ignored = parseIgnoredRules(raw);
  if (ignored?.all) return null;
  const active = stripPassiveHeredocs(raw);
  const unquoted = stripQuotedSegments(active);
  for (const rule of DESTRUCTIVE_COMMAND_RULES) {
    if (ignored?.ids.has(rule.id.toLowerCase())) continue;
    // Allow SQL DDL detection inside `psql -c "DROP TABLE..."` / `sqlite3 ... "DROP TABLE..."`,
    // while checking shell commands (`rm -rf`, `git push --force`, etc.) on unquoted tokens to avoid false positives on search/commit messages.
    const target =
      rule.id === "sql-destructive" && /\b(?:psql|mysql|sqlite3|sqlcmd|duckdb)\b/i.test(unquoted) ? active : unquoted;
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
const REWRITE_BYPASS_RE = /(?:^|\s)#\s*allow-(?:raw|shell)\b/i;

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
  if (!cmd || COMPLEX_SHELL_RE.test(cmd) || REWRITE_BYPASS_RE.test(cmd)) return null;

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
