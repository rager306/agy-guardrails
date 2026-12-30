/**
 * Public entrypoint barrel for `agy-guardrails` shared policy, runtime, and shell helpers.
 * Re-exports 100% of the runtime, policy, secret/path guard, and shell-rewrite APIs.
 */

export {
  checkDirtyOrLargeShrink,
  computeRelativePathForBoundary,
  DEFAULT_POLICY,
  DESTRUCTIVE_COMMAND_RULES,
  IGNORE_RE,
  isLiteralPathRule,
  isPathWithinPrefix,
  isProtectedConfigModification,
  isSensitiveTargetPath,
  loadPolicy,
  matchDenyPattern,
  matchesAnyPathPattern,
  matchesPathPattern,
  normalizePathForBoundary,
  PROTECTED_CONFIG_FILES,
  parseIgnoredRules,
  SECRET_RULES,
  scanTextForSecrets,
} from "./guard-policy.mjs";
export {
  appendAuditEvent,
  attachStdoutEpipeHandler,
  canonicalizePath,
  DEFAULT_AUDIT_KEEP_LINES,
  DEFAULT_AUDIT_MAX_BYTES,
  DEFAULT_LAST_SEEN_INTERVAL_MS,
  DEFAULT_MAX_STDIN_BYTES,
  installHookWatchdog,
  isLikelyBinaryFile,
  isWslUncPath,
  loadSharedDecisionConfig,
  readBoundedStdinAsync,
  readEnvVarFromFile,
  readJsonFileSafe,
  readPluginManifest,
  readPluginVersion,
  redactSnippetForAudit,
  resolveAuditLogPath,
  resolveDefaultAuditPaths,
  resolveGeminiConfigDir,
  resolveGeminiRootDir,
  stripBom,
  touchLastSeen,
} from "./guard-runtime.mjs";
export {
  matchDestructiveCommand,
  matchGitHookBypass,
  rewriteNoisyCommand,
  stripPassiveHeredocs,
} from "./guard-shell.mjs";
