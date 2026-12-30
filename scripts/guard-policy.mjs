/**
 * Declarative policy loader, secret scanner, sensitive/config path guards,
 * and anti-clobber overwrite checks for `agy-guardrails`.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { canonicalizePath, isLikelyBinaryFile, isWslUncPath, readJsonFileSafe, stripBom } from "./guard-runtime.mjs";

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
      /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{16,}|tvly-[A-Za-z0-9_-]{16,}|jina_[A-Za-z0-9_-]{16,})\b/,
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

const BOOL_FALSE = new Set(["0", "false", "no", "off"]);
const BOOL_TRUE = new Set(["1", "true", "yes", "on"]);
const VALID_MODES = new Set(["enforce", "audit", "off"]);
const VALID_PROFILES = new Set(["minimal", "standard", "strict"]);

function isWslOnWindows(p) {
  return process.platform === "win32" && isWslUncPath(p);
}

function parseBoolEnv(raw, fallback) {
  if (raw == null) return fallback;
  const v = String(raw).trim().toLowerCase();
  if (!v) return fallback;
  if (BOOL_FALSE.has(v)) return false;
  return BOOL_TRUE.has(v) ? true : fallback;
}

function resolveBoolFeature(envVal, repoVal, presetVal) {
  const base = typeof repoVal === "boolean" ? repoVal : presetVal;
  return parseBoolEnv(envVal, base);
}

function resolveEnumValue(raw, validSet, fallback, diag = null) {
  if (raw == null || String(raw).trim() === "") return fallback;
  const cand = String(raw).trim().toLowerCase();
  if (validSet.has(cand)) return cand;
  if (diag?.warnings && diag?.fieldName) {
    diag.warnings.push(`Invalid ${diag.fieldName}="${cand}"; using "${fallback}".`);
  }
  return fallback;
}

function collectInvalidRegexWarnings(patterns, fieldName, warnings) {
  for (const pat of patterns) {
    try {
      new RegExp(pat, "i");
    } catch (err) {
      warnings.push(`Invalid regex in ${fieldName} (${pat}): ${String(err?.message || err)}`);
    }
  }
}

function parseBoundedNumber(raw, min, max, fallback) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return n >= min && n <= max ? n : fallback;
}

function parseBoundedInt(raw, min, fallback) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.floor(n);
}

function filterNonEmptyStrings(list) {
  if (!Array.isArray(list)) return [];
  return list.filter((s) => typeof s === "string" && s.trim());
}

function collectDisabledRules(repoCfg, env) {
  const disabledSet = new Set();
  for (const r of filterNonEmptyStrings(repoCfg?.disabledRules)) {
    disabledSet.add(r.trim().toLowerCase());
  }
  if (typeof env.AGY_GUARDRAILS_DISABLED_RULES === "string") {
    for (const r of env.AGY_GUARDRAILS_DISABLED_RULES.split(",")) {
      if (r.trim()) disabledSet.add(r.trim().toLowerCase());
    }
  }
  return [...disabledSet];
}

function resolveClobberSettings(repoCfg, env) {
  const envRatio = String(env.AGY_GUARDRAILS_CLOBBER_RATIO ?? "").trim();
  const envLarge = String(env.AGY_GUARDRAILS_LARGE_OVERWRITE_LINES ?? "").trim();
  return {
    clobberShrinkRatio: parseBoundedNumber(
      envRatio !== "" ? envRatio : repoCfg?.clobberShrinkRatio,
      0.1,
      0.95,
      DEFAULT_POLICY.clobberShrinkRatio,
    ),
    clobberMinExistingLines: parseBoundedInt(
      repoCfg?.clobberMinExistingLines,
      2,
      DEFAULT_POLICY.clobberMinExistingLines,
    ),
    clobberLargeFileLines: parseBoundedInt(
      envLarge !== "" ? envLarge : repoCfg?.clobberLargeFileLines,
      0,
      DEFAULT_POLICY.clobberLargeFileLines,
    ),
  };
}

function resolveFeatureFlags(repoCfg, env, preset) {
  return {
    blockSecrets: resolveBoolFeature(env.AGY_GUARDRAILS_SECRETS, repoCfg?.blockSecrets, preset.blockSecrets),
    guardSensitiveFiles: resolveBoolFeature(
      env.AGY_GUARDRAILS_SENSITIVE_FILES,
      repoCfg?.guardSensitiveFiles,
      preset.guardSensitiveFiles,
    ),
    guardConfigTampering: resolveBoolFeature(
      env.AGY_GUARDRAILS_CONFIG_PROTECTION,
      repoCfg?.guardConfigTampering,
      preset.guardConfigTampering,
    ),
    guardDestructiveCommands: resolveBoolFeature(
      env.AGY_GUARDRAILS_DESTRUCTIVE,
      repoCfg?.guardDestructiveCommands,
      preset.guardDestructiveCommands,
    ),
    guardGitHookBypass: resolveBoolFeature(
      env.AGY_GUARDRAILS_NO_VERIFY,
      repoCfg?.guardGitHookBypass,
      preset.guardGitHookBypass,
    ),
    guardDirtyOverwrite: resolveBoolFeature(
      env.AGY_GUARDRAILS_CLOBBER,
      repoCfg?.guardDirtyOverwrite,
      preset.guardDirtyOverwrite,
    ),
    rewriteNoisyCommands: resolveBoolFeature(
      env.AGY_GUARDRAILS_REWRITE,
      repoCfg?.rewriteNoisyCommands,
      preset.rewriteNoisyCommands,
    ),
  };
}

function loadRepoGuardrailsConfig(wsRoot) {
  if (!wsRoot || isWslOnWindows(wsRoot)) return null;
  return readJsonFileSafe(path.join(wsRoot, ".agents", "guardrails.json"));
}

function resolvePassDecision(env, repoCfg) {
  const raw = env.AGY_GUARDRAILS_PASS_DECISION || repoCfg?.passDecision || DEFAULT_POLICY.passDecision;
  return String(raw).trim().toLowerCase() === "ask" ? "ask" : "allow";
}

function resolveSensitivePatterns(repoCfg) {
  const custom = filterNonEmptyStrings(repoCfg?.sensitiveFilePatterns);
  return custom.length > 0 ? custom : [...DEFAULT_POLICY.sensitiveFilePatterns];
}

function pickModeRaw(env, repoCfg) {
  return env.AGY_GUARDRAILS_MODE || repoCfg?.mode;
}

function pickProfileRaw(env, repoCfg) {
  return env.AGY_GUARDRAILS_PROFILE || repoCfg?.profile;
}

function readStageFileRaw(wsRoot) {
  if (!wsRoot || isWslOnWindows(wsRoot)) return "";
  const stagePath = path.join(wsRoot, ".agents", ".stage");
  if (!fs.existsSync(stagePath)) return "";
  try {
    const st = fs.statSync(stagePath);
    if (!st.isFile() || st.size === 0) return "";
    if (st.size > 16 * 1024) return "";
    return stripBom(fs.readFileSync(stagePath, "utf8")).trim();
  } catch {
    return "";
  }
}

function parseStageSpec(raw) {
  if (!raw) return null;
  if (raw.startsWith("{")) {
    try {
      const parsed = JSON.parse(raw);
      const stage = String(parsed?.stage || "")
        .trim()
        .toLowerCase();
      return stage ? { stage, lockedPaths: filterNonEmptyStrings(parsed.lockedPaths) } : null;
    } catch {
      return null;
    }
  }
  const firstLine = raw.split(/\r?\n/)[0].trim().toLowerCase();
  return firstLine ? { stage: firstLine, lockedPaths: [] } : null;
}

export function loadStageLock(wsRoot, repoCfg = null) {
  const spec = parseStageSpec(readStageFileRaw(wsRoot));
  if (!spec) return null;
  const fromCfg = filterNonEmptyStrings(repoCfg?.stageLockedPaths?.[spec.stage]);
  const lockedPaths = [...new Set([...spec.lockedPaths, ...fromCfg])];
  return lockedPaths.length > 0 ? { stage: spec.stage, lockedPaths } : null;
}

export function loadPolicy(wsRoot = "", env = process.env) {
  const repoCfg = loadRepoGuardrailsConfig(wsRoot);
  const policyWarnings = [];
  const mode = resolveEnumValue(pickModeRaw(env, repoCfg), VALID_MODES, DEFAULT_POLICY.mode, {
    fieldName: "mode",
    warnings: policyWarnings,
  });
  const profile = resolveEnumValue(pickProfileRaw(env, repoCfg), VALID_PROFILES, DEFAULT_POLICY.profile, {
    fieldName: "profile",
    warnings: policyWarnings,
  });
  const denyCommands = filterNonEmptyStrings(repoCfg?.denyCommands);
  const denyPaths = filterNonEmptyStrings(repoCfg?.denyPaths);
  const sensitiveFilePatterns = resolveSensitivePatterns(repoCfg);
  collectInvalidRegexWarnings(denyCommands, "denyCommands", policyWarnings);
  collectInvalidRegexWarnings(denyPaths, "denyPaths", policyWarnings);
  collectInvalidRegexWarnings(
    filterNonEmptyStrings(repoCfg?.sensitiveFilePatterns),
    "sensitiveFilePatterns",
    policyWarnings,
  );
  return {
    mode,
    profile,
    passDecision: resolvePassDecision(env, repoCfg),
    ...resolveFeatureFlags(repoCfg, env, PROFILE_PRESETS[profile]),
    ...resolveClobberSettings(repoCfg, env),
    disabledRules: collectDisabledRules(repoCfg, env),
    denyCommands,
    denyPaths,
    stageLock: loadStageLock(wsRoot, repoCfg),
    sensitiveFilePatterns,
    policyWarnings,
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

function buildSecretFinding(rule, lineNumber) {
  return {
    ruleId: rule.id,
    severity: rule.severity || "HIGH",
    line: lineNumber,
    message: rule.message || rule.id,
  };
}

function scanSingleLineForSecrets(line, lineNumber, allRules, findings) {
  const ignored = parseIgnoredRules(line);
  if (ignored?.all) return;
  for (const rule of allRules) {
    if (ignored?.ids.has(rule.id.toLowerCase())) continue;
    rule.regex.lastIndex = 0;
    if (rule.regex.test(line)) findings.push(buildSecretFinding(rule, lineNumber));
  }
}

export function scanTextForSecrets(text, extraRules = []) {
  const findings = [];
  const allRules = [...SECRET_RULES, ...extraRules];
  const lines = String(text ?? "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    scanSingleLineForSecrets(lines[i], i + 1, allRules, findings);
  }
  return findings;
}

function isInsideBaseDir(rel) {
  if (!rel) return false;
  if (rel.startsWith("..")) return false;
  return !path.isAbsolute(rel);
}

function addRelCandidate(candidates, baseDir, targetAbs) {
  const rel = path.relative(baseDir, targetAbs).replace(/\\/g, "/");
  if (isInsideBaseDir(rel)) candidates.add(rel);
}

function addCanonicalCandidates(candidates, raw, wsRoot) {
  const canon = canonicalizePath(raw);
  candidates.add(canon.replace(/\\/g, "/"));
  if (wsRoot && !isWslOnWindows(wsRoot)) addRelCandidate(candidates, canonicalizePath(wsRoot), canon);
}

function collectSensitivePathCandidates(raw, wsRoot) {
  const absResolved = path.resolve(raw);
  const candidates = new Set([raw.replace(/\\/g, "/"), absResolved.replace(/\\/g, "/")]);
  if (!isWslOnWindows(raw)) addCanonicalCandidates(candidates, raw, wsRoot);
  if (wsRoot) addRelCandidate(candidates, path.resolve(wsRoot), absResolved);
  return candidates;
}

function testPatternSafe(pat, text) {
  try {
    return new RegExp(pat, "i").test(text);
  } catch {
    return false;
  }
}

function matchesAnyRegex(norm, patterns) {
  for (const pat of patterns) {
    if (testPatternSafe(pat, norm)) return true;
  }
  return false;
}

export function isSensitiveTargetPath(targetPath, patterns = DEFAULT_POLICY.sensitiveFilePatterns, wsRoot = "") {
  const raw = String(targetPath || "").trim();
  if (!raw) return false;
  for (const norm of collectSensitivePathCandidates(raw, wsRoot)) {
    if (matchesAnyRegex(norm, patterns)) return true;
  }
  return false;
}

export function isProtectedConfigModification(targetPath) {
  const raw = String(targetPath || "").trim();
  if (!raw || isWslOnWindows(raw)) return false;
  const abs = canonicalizePath(raw);
  if (!PROTECTED_CONFIG_FILES.has(path.basename(abs).toLowerCase())) return false;
  try {
    return fs.existsSync(abs) && fs.statSync(abs).isFile();
  } catch {
    return false;
  }
}

export function matchDenyPattern(text, patterns = []) {
  const raw = String(text || "").trim();
  if (!raw) return null;
  if (!Array.isArray(patterns) || patterns.length === 0) return null;
  for (const pat of patterns) {
    if (typeof pat !== "string" || !pat.trim()) continue;
    if (testPatternSafe(pat, raw)) return pat;
  }
  return null;
}

function statSafe(abs) {
  try {
    return fs.statSync(abs);
  } catch {
    return null;
  }
}

function isReadableClobberFile(st) {
  if (!st?.isFile()) return false;
  if (st.size === 0) return false;
  return st.size <= 2 * 1024 * 1024;
}

function readExistingTextForClobber(abs) {
  if (!fs.existsSync(abs)) return null;
  if (!isReadableClobberFile(statSafe(abs))) return null;
  if (isLikelyBinaryFile(abs)) return null;
  try {
    return stripBom(fs.readFileSync(abs, "utf8"));
  } catch {
    return null;
  }
}

function countNonEmptyLines(text) {
  return text.split(/\r?\n/).filter((l) => l.trim().length > 0).length;
}

function isTrackedGitDirtyOutput(stdout) {
  const lines = String(stdout || "")
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);
  return lines.some((l) => !l.startsWith("?? "));
}

function isFileGitDirty(abs) {
  try {
    const res = spawnSync("git", ["-C", path.dirname(abs), "status", "--porcelain", "--", path.basename(abs)], {
      encoding: "utf8",
      timeout: 600,
      windowsHide: true,
    });
    return res.status === 0 && isTrackedGitDirtyOutput(res.stdout);
  } catch {
    return false;
  }
}

function checkLineShrink(base, oldLines, newLines, policy) {
  if (oldLines < policy.clobberMinExistingLines) return null;
  if ((oldLines - newLines) / oldLines <= policy.clobberShrinkRatio) return null;
  return {
    code: "large-shrink-overwrite",
    reason: `Overwriting ${base} shrinks content from ${oldLines} to ${newLines} non-empty lines (> ${Math.round(policy.clobberShrinkRatio * 100)}% drop).`,
  };
}

function checkLargeOverwrite(base, oldLines, policy) {
  const largeThreshold = policy.clobberLargeFileLines ?? DEFAULT_POLICY.clobberLargeFileLines;
  if (largeThreshold <= 0 || oldLines < largeThreshold) return null;
  return {
    code: "large-file-full-overwrite",
    reason: `Full overwrite targets large file ${base} (${oldLines} non-empty lines >= ${largeThreshold}); prefer targeted edit_file diffs.`,
  };
}

function checkLineShrinkOrLarge(abs, oldLines, newLines, policy) {
  const base = path.basename(abs);
  return checkLineShrink(base, oldLines, newLines, policy) || checkLargeOverwrite(base, oldLines, policy);
}

export function checkDirtyOrLargeShrink(targetPath, newContent, policy = DEFAULT_POLICY) {
  if (!targetPath || typeof newContent !== "string") return null;
  if (isWslOnWindows(targetPath)) return null;
  const abs = canonicalizePath(targetPath);
  const existing = readExistingTextForClobber(abs);
  if (existing === null) return null;

  const lineIssue = checkLineShrinkOrLarge(abs, countNonEmptyLines(existing), countNonEmptyLines(newContent), policy);
  if (lineIssue) return lineIssue;

  if (isFileGitDirty(abs)) {
    return {
      code: "dirty-file-overwrite",
      reason: `Full overwrite targets ${path.basename(abs)} which already has uncommitted git modifications.`,
    };
  }
  return null;
}
