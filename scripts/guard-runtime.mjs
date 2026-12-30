/**
 * Foundational cross-platform runtime, stdin/watchdog, shared Decision API config,
 * bounded audit-log I/O, and canonical path helpers for `agy-guardrails`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MANIFEST_CACHE = new Map();
const VALID_DECISION_ENV_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const MAX_ENV_FILE_BYTES = 64 * 1024;
const AUDIT_DISABLE_WORDS = new Set(["0", "false", "no", "off"]);
const AUDIT_DEFAULT_WORDS = new Set(["1", "true", "yes", "on"]);

export const DEFAULT_MAX_STDIN_BYTES = 2 * 1024 * 1024;
export const DEFAULT_AUDIT_MAX_BYTES = 512 * 1024;
export const DEFAULT_AUDIT_KEEP_LINES = 1_500;
export const DEFAULT_LAST_SEEN_INTERVAL_MS = 60_000;

export function isPlainObject(val) {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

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

function resolveStartDir(fromMetaUrl) {
  try {
    return path.dirname(fileURLToPath(fromMetaUrl));
  } catch {
    return null;
  }
}

function applyManifestFields(manifest, info) {
  if (typeof manifest.name === "string" && manifest.name.trim()) info.name = manifest.name.trim();
  if (typeof manifest.version === "string" && manifest.version.trim()) info.version = manifest.version.trim();
}

export function readPluginManifest(fromMetaUrl = import.meta.url) {
  const startDir = resolveStartDir(fromMetaUrl);
  if (!startDir) return { name: "agy-guardrails", version: "unknown" };
  if (MANIFEST_CACHE.has(startDir)) return MANIFEST_CACHE.get(startDir);

  let dir = startDir;
  const info = { name: "agy-guardrails", version: "unknown" };
  for (let depth = 0; depth < 5; depth += 1) {
    const manifest = readJsonFileSafe(path.join(dir, "plugin.json"));
    if (isPlainObject(manifest)) {
      applyManifestFields(manifest, info);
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

function pauseAndDestroyStdin() {
  try {
    process.stdin.pause();
    process.stdin.destroy();
  } catch {}
}

function toUtf8Buffer(chunk) {
  return Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
}

function appendBoundedChunk(state, chunk, maxBytes, finish) {
  if (state.settled) return;
  const buf = toUtf8Buffer(chunk);
  if (state.total + buf.length >= maxBytes) {
    const remain = maxBytes - state.total;
    if (remain > 0) state.chunks.push(buf.subarray(0, remain));
    pauseAndDestroyStdin();
    finish();
    return;
  }
  state.chunks.push(buf);
  state.total += buf.length;
}

export function readBoundedStdinAsync(maxBytes = DEFAULT_MAX_STDIN_BYTES) {
  return new Promise((resolve) => {
    const state = { chunks: [], total: 0, settled: false };
    const finish = () => {
      if (state.settled) return;
      state.settled = true;
      resolve(state.chunks.length > 0 ? stripBom(Buffer.concat(state.chunks).toString("utf8")) : "");
    };
    try {
      process.stdin.on("data", (chunk) => appendBoundedChunk(state, chunk, maxBytes, finish));
      process.stdin.once("end", finish);
      process.stdin.once("error", finish);
      process.stdin.resume();
    } catch {
      finish();
    }
  });
}

function isParentAlive(startPpid) {
  if (process.ppid !== startPpid) return false;
  try {
    process.kill(startPpid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function isValidDecisionFallback(next) {
  return isPlainObject(next) && typeof next.decision === "string";
}

function startWatchdogHardTimer(deadlineMs, getFallback) {
  const timer = setTimeout(
    () => {
      try {
        process.stdout.write(`${JSON.stringify(getFallback())}\n`);
      } catch {}
      process.exit(0);
    },
    Math.max(500, deadlineMs),
  );
  timer.unref?.();
  return timer;
}

function startParentDeathPoll(startPpid) {
  if (!Number.isInteger(startPpid) || startPpid <= 1) return null;
  const timer = setInterval(() => {
    if (!isParentAlive(startPpid)) process.exit(0);
  }, 2_000);
  timer.unref?.();
  return timer;
}

export function installHookWatchdog(deadlineMs = 4_500) {
  let fallbackObj = { decision: "allow" };
  const hardTimer = startWatchdogHardTimer(deadlineMs, () => fallbackObj);
  const pollTimer = startParentDeathPoll(process.ppid);
  const stop = () => {
    clearTimeout(hardTimer);
    if (pollTimer) clearInterval(pollTimer);
  };
  stop.setFallback = (next) => {
    if (isValidDecisionFallback(next)) fallbackObj = next;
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

function resolveHomeDir(env, homeDir) {
  return homeDir ?? (env.HOME || env.USERPROFILE || os.homedir());
}

export function resolveGeminiRootDir(opts = {}) {
  const env = opts.env ?? process.env;
  const home = resolveHomeDir(env, opts.homeDir);
  const override = (env.GEMINI_HOME || "").trim();
  return override ? path.resolve(override) : path.join(home, ".gemini");
}

export function resolveGeminiConfigDir(opts = {}) {
  return path.join(resolveGeminiRootDir(opts), "config");
}

function isInvalidHomePathToken(trimmed) {
  if (!trimmed || trimmed === "~") return true;
  return trimmed.includes("\0");
}

function resolveHomeFilePath(rawPath, homeDir) {
  if (typeof rawPath !== "string") return null;
  const trimmed = rawPath.trim();
  if (isInvalidHomePathToken(trimmed)) return null;
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return homeDir ? path.resolve(homeDir, trimmed.slice(2)) : null;
  }
  return path.isAbsolute(trimmed) ? path.resolve(trimmed) : null;
}

function parseSingleQuotedEnvValue(trimmed) {
  const end = trimmed.indexOf("'", 1);
  return (end >= 1 ? trimmed.slice(1, end) : trimmed.slice(1)).trim();
}

function parseDoubleQuotedEnvValue(trimmed) {
  let out = "";
  let i = 1;
  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (ch === "\\" && i + 1 < trimmed.length) {
      out += trimmed[i + 1];
      i += 2;
      continue;
    }
    if (ch === '"') break;
    out += ch;
    i += 1;
  }
  return out.trim();
}

function parseEnvFileValue(rawVal) {
  const trimmed = rawVal.trim();
  if (!trimmed || trimmed.startsWith("#")) return "";
  if (trimmed.startsWith("'")) return parseSingleQuotedEnvValue(trimmed);
  if (trimmed.startsWith('"')) return parseDoubleQuotedEnvValue(trimmed);
  return trimmed.replace(/\s+#.*$/, "").trim();
}

function scanEnvLinesForVar(text, varName) {
  let found = "";
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (m && m[1] === varName) found = parseEnvFileValue(m[2]);
  }
  return found;
}

function statReadableFile(resolved) {
  try {
    return { ok: true, st: fs.statSync(resolved) };
  } catch (err) {
    return { ok: false, status: err?.code === "ENOENT" ? "missing" : "unreadable" };
  }
}

function readValidEnvFileText(resolved) {
  const statRes = statReadableFile(resolved);
  if (!statRes.ok) return { ok: false, status: statRes.status, mode: null };
  const { st } = statRes;
  if (!st.isFile() || st.size > MAX_ENV_FILE_BYTES) {
    return { ok: false, status: "unreadable", mode: st.mode };
  }
  try {
    return { ok: true, text: stripBom(fs.readFileSync(resolved, "utf8")), mode: st.mode };
  } catch {
    return { ok: false, status: "unreadable", mode: st.mode };
  }
}

export function readEnvVarFromFile(rawPath, varName, homeDir) {
  if (typeof rawPath !== "string" || !rawPath.trim()) {
    return { value: "", path: null, status: "unset", mode: null };
  }
  const resolved = resolveHomeFilePath(rawPath, homeDir);
  if (!resolved) return { value: "", path: null, status: "invalid_path", mode: null };
  const fileRes = readValidEnvFileText(resolved);
  if (!fileRes.ok) return { value: "", path: resolved, status: fileRes.status, mode: fileRes.mode };
  const found = scanEnvLinesForVar(fileRes.text, varName);
  return { value: found, path: resolved, status: found ? "loaded" : "not_found_in_file", mode: fileRes.mode };
}

function resolveOmpAgentDir(env, home) {
  const direct = (env.PI_CODING_AGENT_DIR || "").trim();
  if (direct) return path.resolve(direct);
  const cfgDir = (env.PI_CONFIG_DIR || "").trim();
  return cfgDir ? path.join(path.resolve(cfgDir), "agent") : path.join(home, ".omp", "agent");
}

function loadRawDecisionConfigFile(env, home) {
  const geminiPath = path.join(resolveGeminiConfigDir({ env, homeDir: home }), "decision.json");
  const geminiRaw = readJsonFileSafe(geminiPath);
  if (isPlainObject(geminiRaw)) return { sourcePath: geminiPath, raw: geminiRaw };
  const ompPath = path.join(resolveOmpAgentDir(env, home), "decision.json");
  const ompRaw = readJsonFileSafe(ompPath);
  if (isPlainObject(ompRaw)) return { sourcePath: ompPath, raw: ompRaw };
  return { sourcePath: null, raw: null };
}

function resolveApiKeyEnvName(raw) {
  const name = typeof raw?.apiKeyEnv === "string" ? raw.apiKeyEnv.trim() : "";
  return VALID_DECISION_ENV_NAME_RE.test(name) ? name : "GEMINI_API_KEY";
}

function buildEnvKeyResult(apiKeyEnv, rawApiKeyEnvFile, envApiKey, home) {
  const resolvedPath = rawApiKeyEnvFile ? resolveHomeFilePath(rawApiKeyEnvFile, home) : null;
  const status = rawApiKeyEnvFile ? (resolvedPath ? "skipped" : "invalid_path") : "unset";
  return {
    apiKeyEnv,
    rawApiKeyEnvFile,
    apiKeyEnvFile: resolvedPath,
    apiKeyEnvFileStatus: status,
    apiKeySource: "env",
    apiKey: envApiKey,
  };
}

function buildEmptyKeyResult(apiKeyEnv) {
  return {
    apiKeyEnv,
    rawApiKeyEnvFile: "",
    apiKeyEnvFile: null,
    apiKeyEnvFileStatus: "unset",
    apiKeySource: "none",
    apiKey: "",
  };
}

function resolveDecisionApiKey(raw, env, home) {
  const apiKeyEnv = resolveApiKeyEnvName(raw);
  const rawApiKeyEnvFile = typeof raw?.apiKeyEnvFile === "string" ? raw.apiKeyEnvFile.trim() : "";
  const envApiKey = typeof env?.[apiKeyEnv] === "string" ? env[apiKeyEnv].trim() : "";
  if (envApiKey) return buildEnvKeyResult(apiKeyEnv, rawApiKeyEnvFile, envApiKey, home);
  if (!rawApiKeyEnvFile) return buildEmptyKeyResult(apiKeyEnv);
  const fileRes = readEnvVarFromFile(rawApiKeyEnvFile, apiKeyEnv, home);
  return {
    apiKeyEnv,
    rawApiKeyEnvFile,
    apiKeyEnvFile: fileRes.path,
    apiKeyEnvFileStatus: fileRes.status,
    apiKeySource: fileRes.value ? "env_file" : "none",
    apiKey: fileRes.value,
  };
}

function parseDecisionTimeoutMs(raw) {
  const n = Number(raw?.timeoutMs);
  if (!Number.isFinite(n)) return null;
  return n >= 300 && n <= 30_000 ? Math.floor(n) : null;
}

function resolveDecisionModel(raw, env) {
  const envModel = String(env?.AGY_DECISION_MODEL || env?.GEMINI_DECISION_MODEL || "").trim();
  if (envModel) return envModel;
  const cfgModel = typeof raw?.model === "string" ? raw.model.trim() : "";
  return cfgModel || "gemini-decision-2";
}

function hasLiteralApiKeyField(raw) {
  return Boolean(raw && ("apiKey" in raw || "api_key" in raw));
}

function resolveGuardrailsGrayZone(raw) {
  return isPlainObject(raw?.guardrailsGrayZone) ? raw.guardrailsGrayZone : {};
}

export function loadSharedDecisionConfig(opts = {}) {
  const env = opts.env ?? process.env;
  const home = resolveHomeDir(env, opts.homeDir);
  const { sourcePath, raw } = loadRawDecisionConfigFile(env, home);
  const keyInfo = resolveDecisionApiKey(raw, env, home);
  return {
    sourcePath,
    enabled: typeof raw?.enabled === "boolean" ? raw.enabled : undefined,
    model: resolveDecisionModel(raw, env),
    ...keyInfo,
    hasApiKey: keyInfo.apiKey.length > 0,
    timeoutMs: parseDecisionTimeoutMs(raw),
    literalApiKeyIgnored: hasLiteralApiKeyField(raw),
    guardrailsGrayZone: resolveGuardrailsGrayZone(raw),
  };
}

export function resolveAuditLogPath(env = process.env) {
  const raw = String(env?.AGY_GUARDRAILS_AUDIT_LOG ?? "").trim();
  if (raw) {
    const low = raw.toLowerCase();
    if (AUDIT_DISABLE_WORDS.has(low)) return "";
    if (!AUDIT_DEFAULT_WORDS.has(low)) return path.resolve(raw);
  }
  const pluginData = String(env?.PLUGIN_DATA ?? "").trim();
  return pluginData ? path.join(pluginData, "audit.jsonl") : "";
}

function appendUniqueAuditPath(candidates, seen, surface, filePath) {
  if (!filePath) return;
  const abs = path.resolve(filePath);
  const key = process.platform === "win32" ? abs.toLowerCase() : abs;
  if (seen.has(key)) return;
  seen.add(key);
  candidates.push({ surface, path: abs, lastSeenPath: path.join(path.dirname(abs), "last-seen.json") });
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
  appendUniqueAuditPath(
    candidates,
    seen,
    "cli",
    path.join(geminiRoot, "antigravity-cli", "plugin_data", "agy-guardrails", "audit.jsonl"),
  );
  appendUniqueAuditPath(
    candidates,
    seen,
    "app",
    path.join(geminiRoot, "antigravity", "plugin_data", "agy-guardrails", "audit.jsonl"),
  );
  appendUniqueAuditPath(
    candidates,
    seen,
    "ide",
    path.join(geminiRoot, "antigravity-ide", "plugin_data", "agy-guardrails", "audit.jsonl"),
  );
  appendUniqueAuditPath(candidates, seen, "env", resolveAuditLogPath(env));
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
  return out.length <= maxChars ? out : `${out.slice(0, Math.max(8, maxChars - 3))}...`;
}

function writeAtomicSecureFile(targetPath, content, nowMs) {
  const nonce = Math.random().toString(16).slice(2, 10);
  const tmpPath = `${targetPath}.${process.pid}.${nowMs}.${nonce}.tmp`;
  fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
  try {
    fs.renameSync(tmpPath, targetPath);
    return true;
  } catch {
    try {
      fs.unlinkSync(tmpPath);
    } catch {}
    return false;
  }
}

function acquireAuditTrimLock(lockPath) {
  try {
    const fd = fs.openSync(lockPath, "wx", 0o600);
    fs.closeSync(fd);
    return true;
  } catch (err) {
    if (err?.code !== "EEXIST") return false;
    try {
      if (Date.now() - fs.statSync(lockPath).mtimeMs <= 15_000) return false;
      fs.unlinkSync(lockPath);
      const fd = fs.openSync(lockPath, "wx", 0o600);
      fs.closeSync(fd);
      return true;
    } catch {
      return false;
    }
  }
}

function trimAuditFileIfOversized(auditPath, maxBytes, keepLines) {
  if (fs.statSync(auditPath).size <= maxBytes) return;
  const lockPath = `${auditPath}.trim.lock`;
  if (!acquireAuditTrimLock(lockPath)) return;
  try {
    if (fs.statSync(auditPath).size <= maxBytes) return;
    const lines = stripBom(fs.readFileSync(auditPath, "utf8"))
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0);
    writeAtomicSecureFile(auditPath, `${lines.slice(-keepLines).join("\n")}\n`, Date.now());
  } finally {
    try {
      fs.unlinkSync(lockPath);
    } catch {}
  }
}

function resolveAuditRotationOpts(opts) {
  const maxBytes = Number.isFinite(opts.maxBytes) ? Math.max(1024, opts.maxBytes) : DEFAULT_AUDIT_MAX_BYTES;
  const keepLines = Number.isFinite(opts.keepLines)
    ? Math.max(10, Math.floor(opts.keepLines))
    : DEFAULT_AUDIT_KEEP_LINES;
  return { maxBytes, keepLines };
}

export function appendAuditEvent(auditPath, event, opts = {}) {
  if (!auditPath) return false;
  if (!event || typeof event !== "object") return false;
  const { maxBytes, keepLines } = resolveAuditRotationOpts(opts);
  try {
    fs.mkdirSync(path.dirname(auditPath), { recursive: true, mode: 0o700 });
    fs.appendFileSync(auditPath, `${JSON.stringify(event)}\n`, { encoding: "utf8", mode: 0o600 });
    trimAuditFileIfOversized(auditPath, maxBytes, keepLines);
    return true;
  } catch {
    return false;
  }
}

function isWithinLastSeenInterval(markerPath, minIntervalMs, nowMs) {
  if (minIntervalMs <= 0) return false;
  if (!fs.existsSync(markerPath)) return false;
  return nowMs - fs.statSync(markerPath).mtimeMs < minIntervalMs;
}

function resolveLastSeenInterval(opts) {
  return Number.isFinite(opts.minIntervalMs) ? Math.max(0, opts.minIntervalMs) : DEFAULT_LAST_SEEN_INTERVAL_MS;
}

export function touchLastSeen(auditPath, meta, opts = {}) {
  if (!auditPath) return false;
  const minIntervalMs = resolveLastSeenInterval(opts);
  const nowMs = typeof opts.nowMs === "function" ? opts.nowMs() : Date.now();
  const dir = path.dirname(auditPath);
  const markerPath = path.join(dir, "last-seen.json");
  try {
    if (isWithinLastSeenInterval(markerPath, minIntervalMs, nowMs)) return false;
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    return writeAtomicSecureFile(markerPath, `${JSON.stringify(meta)}\n`, nowMs);
  } catch {
    return false;
  }
}

function isUtf16LeBom(buf, n) {
  if (n < 2) return false;
  return buf[0] === 0xff && buf[1] === 0xfe;
}

function isUtf16BeBom(buf, n) {
  if (n < 2) return false;
  return buf[0] === 0xfe && buf[1] === 0xff;
}

function isUtf8Bom(buf, n) {
  if (n < 3) return false;
  if (buf[0] !== 0xef || buf[1] !== 0xbb) return false;
  return buf[2] === 0xbf;
}

function hasTextBomPrefix(buf, n) {
  if (isUtf16LeBom(buf, n)) return true;
  if (isUtf16BeBom(buf, n)) return true;
  return isUtf8Bom(buf, n);
}

function hasPdfMagicHeader(buf, n) {
  return n >= 4 && buf.subarray(0, 4).toString("ascii") === "%PDF";
}

function detectBinaryFromBuffer(buf, n) {
  if (n <= 0 || hasTextBomPrefix(buf, n)) return false;
  if (hasPdfMagicHeader(buf, n)) return true;
  return buf.subarray(0, n).includes(0);
}

export function isLikelyBinaryFile(filePath) {
  try {
    const fd = fs.openSync(filePath, "r");
    try {
      const buf = Buffer.alloc(512);
      return detectBinaryFromBuffer(buf, fs.readSync(fd, buf, 0, 512, 0));
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return false;
  }
}

export function canonicalizePath(targetPath) {
  const abs = path.resolve(targetPath);
  const trailing = [];
  let cur = abs;
  for (;;) {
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
