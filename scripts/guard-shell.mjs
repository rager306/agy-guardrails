/**
 * Shell command parsing, passive heredoc stripping, destructive / git-hook-bypass
 * matching, and conservative noisy-command rewriting for `agy-guardrails`.
 */

import path from "node:path";
import { DESTRUCTIVE_COMMAND_RULES, parseIgnoredRules } from "./guard-policy.mjs";
import { canonicalizePath } from "./guard-runtime.mjs";

const PASSIVE_HEREDOC_CMD_RE = /^(?:(?:command|builtin|env)\s+)?(?:(?:\.\/|\/(?:[\w.+-]+\/)*)?(?:cat|tee))(?=\s|[<>])/;
const HEREDOC_OP_RE = /^<<(-?)\s*(?:'([A-Za-z_][A-Za-z0-9_]*)'|"([A-Za-z_][A-Za-z0-9_]*)"|([A-Za-z_][A-Za-z0-9_]*))/;
const GIT_PREFIX_RE =
  "(?:\\s+(?:--no-pager|-C(?:\\s+\\S+|\\S+)|-c(?:\\s+\\S+|\\S+)|--git-dir(?:=\\S+|\\s+\\S+)|--work-tree(?:=\\S+|\\s+\\S+)))*";
const GIT_NO_VERIFY_RE = new RegExp(
  `\\bgit${GIT_PREFIX_RE}\\s+(?:(?:commit|push)\\b[^\\r\\n;&|]*\\s--no-verify\\b|commit\\b[^\\r\\n;&|]*\\s-[A-Za-z]*n[A-Za-z]*(?=\\s|$))`,
  "i",
);
const GIT_HOOKS_PATH_RE = /\bgit\b[^\r\n;&|]*\s-c\s*(?:__Q__|["']?core\.hookspath\s*=)/i;
const GIT_HOOKS_PATH_RAW_RE = /\bgit\b[^\r\n;&|]*\s-c\s*["']?core\.hookspath\s*=/i;
const SQL_CLIENT_RE = /\b(?:psql|mysql|sqlite3|sqlcmd|duckdb)\b/i;
const COMPLEX_SHELL_RE = /[\r\n|;&<>`]|(?:\$\()/;
const REWRITE_BYPASS_RE = /(?:^|\s)#\s*allow-(?:raw|shell)\b/i;

function scanSingleQuoted(str, startIdx) {
  let i = startIdx + 1;
  while (i < str.length && str[i] !== "'") i += 1;
  return i < str.length ? i + 1 : -1;
}

function scanDoubleQuoted(str, startIdx) {
  let i = startIdx + 1;
  while (i < str.length) {
    if (str[i] === "\\" && i + 1 < str.length) {
      i += 2;
      continue;
    }
    if (str[i] === '"') return i + 1;
    i += 1;
  }
  return -1;
}

function isQuoteChar(ch) {
  return ch === "'" || ch === '"';
}

function scanQuotedFrom(str, startIdx) {
  return str[startIdx] === "'" ? scanSingleQuoted(str, startIdx) : scanDoubleQuoted(str, startIdx);
}

function advanceNonHeredocChar(line, i) {
  if (isQuoteChar(line[i])) return scanQuotedFrom(line, i);
  if (line[i] === "\\" && i + 1 < line.length) return i + 2;
  return i + 1;
}

function isHeredocStartAt(line, i) {
  return line[i] === "<" && line[i + 1] === "<";
}

function findUniqueUnquotedHeredocIndex(line) {
  if (line.endsWith("\\") || line.includes("#")) return -1;
  let foundIdx = -1;
  let i = 0;
  while (i < line.length) {
    if (isHeredocStartAt(line, i)) {
      if (foundIdx !== -1) return -1;
      foundIdx = i;
      i += 2;
      continue;
    }
    const next = advanceNonHeredocChar(line, i);
    if (next < 0) return -1;
    i = next;
  }
  return foundIdx;
}

function buildHeredocSpec(m) {
  return { stripTabs: m[1] === "-", quoted: Boolean(m[2] || m[3]), delimiter: m[2] || m[3] || m[4] };
}

function parsePassiveHeredocHeader(trimmed) {
  if (/[;&|()`]/.test(trimmed) || trimmed.includes("$(")) return null;
  if (!PASSIVE_HEREDOC_CMD_RE.test(trimmed)) return null;
  const opIdx = findUniqueUnquotedHeredocIndex(trimmed);
  if (opIdx < 0) return null;
  const m = HEREDOC_OP_RE.exec(trimmed.slice(opIdx));
  return m ? buildHeredocSpec(m) : null;
}

function findHeredocEnd(lines, startIdx, spec) {
  const body = [];
  for (let j = startIdx + 1; j < lines.length; j += 1) {
    const check = spec.stripTabs ? lines[j].replace(/^\t+/, "") : lines[j];
    if (check === spec.delimiter) return { endIdx: j, bodyStr: body.join("\n") };
    body.push(lines[j]);
  }
  return { endIdx: -1, bodyStr: "" };
}

function hasUnquotedExpansion(spec, bodyStr) {
  if (spec.quoted) return false;
  return bodyStr.includes("$(") || bodyStr.includes("`");
}

function findPassiveHeredocSkipEnd(lines, lineIdx) {
  const spec = parsePassiveHeredocHeader(lines[lineIdx].trim());
  if (!spec) return -1;
  const { endIdx, bodyStr } = findHeredocEnd(lines, lineIdx, spec);
  if (endIdx <= lineIdx || hasUnquotedExpansion(spec, bodyStr)) return -1;
  return endIdx;
}

export function stripPassiveHeredocs(cmd) {
  const raw = String(cmd ?? "");
  if (!raw.includes("<<") || !raw.includes("\n")) return raw;
  const lines = raw.split(/\r?\n/);
  const kept = [];
  let i = 0;
  while (i < lines.length) {
    kept.push(lines[i]);
    const endIdx = findPassiveHeredocSkipEnd(lines, i);
    if (endIdx > i) {
      kept.push(lines[endIdx]);
      i = endIdx + 1;
    } else {
      i += 1;
    }
  }
  return kept.join("\n");
}

function consumeQuotedSegment(cmd, startIdx) {
  const next = scanQuotedFrom(cmd, startIdx);
  return next < 0 ? cmd.length : next;
}

function isAttachedLeft(out) {
  return out.length > 0 && /[=\-A-Za-z0-9_./]/.test(out[out.length - 1]);
}

function stripQuotedSegments(cmd) {
  let out = "";
  let i = 0;
  while (i < cmd.length) {
    if (isQuoteChar(cmd[i])) {
      out += isAttachedLeft(out) ? "__Q__ " : " __Q__ ";
      i = consumeQuotedSegment(cmd, i);
    } else {
      out += cmd[i];
      i += 1;
    }
  }
  return out;
}

function isRuleSuppressed(ignored, ruleId) {
  if (!ignored) return false;
  return ignored.all || ignored.ids.has(ruleId);
}

function matchHooksPathOverride(unquoted, active) {
  if (!GIT_HOOKS_PATH_RE.test(unquoted)) return null;
  if (!GIT_HOOKS_PATH_RAW_RE.test(active)) return null;
  return { id: "git-hook-bypass", message: "Git hook override (`-c core.hooksPath=...`)" };
}

export function matchGitHookBypass(cmd) {
  const raw = String(cmd || "").trim();
  if (!raw) return null;
  if (isRuleSuppressed(parseIgnoredRules(raw), "git-hook-bypass")) return null;
  const active = stripPassiveHeredocs(raw);
  const unquoted = stripQuotedSegments(active);
  if (GIT_NO_VERIFY_RE.test(unquoted)) {
    return { id: "git-hook-bypass", message: "Git hook bypass flag (`--no-verify` / `git commit -n`)" };
  }
  return matchHooksPathOverride(unquoted, active);
}

function selectRuleTargetText(ruleId, active, unquoted) {
  if (ruleId === "sql-destructive" && SQL_CLIENT_RE.test(unquoted)) return active;
  return unquoted;
}

const SAFE_RM_FLAGS = new Set([
  "-r",
  "-f",
  "-rf",
  "-fr",
  "-v",
  "-rv",
  "-fv",
  "-rfv",
  "-frv",
  "--recursive",
  "--force",
  "--verbose",
]);
const SAFE_TMP_SUBPATH_RE = /^\/tmp\/[A-Za-z0-9._-]{3,}(?:\/[A-Za-z0-9._-]+)*\/?$/;
const UNSAFE_RM_CHARS_RE = /['"*?~]/;

function isSimpleSafeRmText(raw) {
  if (!raw || COMPLEX_SHELL_RE.test(raw)) return false;
  return !UNSAFE_RM_CHARS_RE.test(raw);
}

function staysInsideCanonicalTmp(tok, tmpBase = "/tmp") {
  const tmpRoot = canonicalizePath(tmpBase);
  const resolved = canonicalizePath(path.join(tmpBase, tok.slice(5)));
  const prefix = tmpRoot.endsWith(path.sep) ? tmpRoot : `${tmpRoot}${path.sep}`;
  if (process.platform === "win32") return resolved.toLowerCase().startsWith(prefix.toLowerCase());
  return resolved.startsWith(prefix);
}

function isSafeTmpPath(tok, tmpBase) {
  if (!SAFE_TMP_SUBPATH_RE.test(tok)) return false;
  if (tok.split("/").includes("..")) return false;
  return staysInsideCanonicalTmp(tok, tmpBase);
}

function isValidRmArg(tok, tmpBase) {
  return tok.startsWith("-") ? SAFE_RM_FLAGS.has(tok) : isSafeTmpPath(tok, tmpBase);
}

export function isSafeScratchRmCommand(cmd, opts = {}) {
  const raw = String(cmd || "").trim();
  if (!isSimpleSafeRmText(raw)) return false;
  const tokens = raw.split(/\s+/).filter(Boolean);
  if (tokens.length < 3 || tokens[0] !== "rm") return false;
  const args = tokens.slice(1);
  const tmpBase = typeof opts?.tmpBase === "string" && opts.tmpBase ? opts.tmpBase : "/tmp";
  return args.every((t) => isValidRmArg(t, tmpBase)) && args.some((t) => !t.startsWith("-"));
}

function shouldSkipDestructiveRule(rule, ignored, active) {
  if (isRuleSuppressed(ignored, rule.id.toLowerCase())) return true;
  return rule.id === "rm-rf-danger" && isSafeScratchRmCommand(active);
}

export function matchDestructiveCommand(cmd) {
  const raw = String(cmd || "").trim();
  if (!raw) return null;
  const ignored = parseIgnoredRules(raw);
  if (ignored?.all) return null;
  const active = stripPassiveHeredocs(raw);
  const unquoted = stripQuotedSegments(active);
  for (const rule of DESTRUCTIVE_COMMAND_RULES) {
    if (shouldSkipDestructiveRule(rule, ignored, active)) continue;
    if (rule.regex.test(selectRuleTargetText(rule.id, active, unquoted))) return rule;
  }
  return null;
}

function skipWhitespace(str, idx) {
  let i = idx;
  while (i < str.length && /\s/.test(str[i])) i += 1;
  return i;
}

function readNextShellToken(str, startIdx) {
  const tokStart = skipWhitespace(str, startIdx);
  if (tokStart >= str.length) return null;
  let i = tokStart;
  let unquoted = "";
  while (i < str.length && !/\s/.test(str[i])) {
    if (isQuoteChar(str[i])) {
      i = consumeQuotedSegment(str, i);
    } else {
      unquoted += str[i];
      i += 1;
    }
  }
  return { tokStart, nextIdx: i, unquoted };
}

function extractOptionText(argsStr) {
  const s = String(argsStr || "");
  const tokens = [];
  let i = 0;
  for (;;) {
    const tok = readNextShellToken(s, i);
    if (!tok || tok.unquoted === "--") break;
    if (tok.unquoted.startsWith("-")) tokens.push(tok.unquoted);
    i = tok.nextIdx;
  }
  return tokens.join(" ");
}

function insertFlagBeforeDashDash(cmd, flag) {
  let i = 0;
  for (;;) {
    const tok = readNextShellToken(cmd, i);
    if (!tok) return `${cmd} ${flag}`;
    if (tok.unquoted === "--") return `${cmd.slice(0, tok.tokStart).trimEnd()} ${flag} ${cmd.slice(tok.tokStart)}`;
    i = tok.nextIdx;
  }
}

const NOISY_REWRITE_RULES = [
  {
    re: /^gh\s+run\s+watch(?:\s+(.*))?$/,
    skipOpts: /(?:^|\s)(?:--compact|--help|-h)(?:\s|$)/,
    build: (cmd) => insertFlagBeforeDashDash(cmd, "--compact"),
    reason: "gh_run_watch_compact",
  },
  {
    re: /^cargo\s+deny\s+(.+)$/,
    skipOpts: /(?:^|\s)(?:-L\S*|--log-level(?:=\S*)?|--help|-h|--version|-V)(?:\s|$)/,
    build: (_cmd, rest) => `cargo deny -L error ${rest}`,
    reason: "cargo_deny_error_level",
  },
  {
    re: /^rg\s+(.+)$/,
    skipOpts:
      /(?:^|\s)(?:-[A-Za-z]*[mclM][A-Za-z0-9]*|--max-count|--max-columns|--count|--count-matches|--files-with-matches|--files|--stats|--version|-V|--help|-h)(?:\s|=|$)/,
    build: (_cmd, rest) => `rg --max-count 20 --max-columns 240 --max-columns-preview ${rest}`,
    reason: "rg_max_count",
  },
  {
    re: /^git\s+grep\s+(.+)$/,
    skipOpts:
      /(?:^|\s)(?:-[A-Za-z]*[mcl][A-Za-z0-9]*|--max-count|--count|--files-with-matches|--name-only|--help|-h)(?:\s|=|$)/,
    build: (_cmd, rest) => `git grep -m 80 ${rest}`,
    reason: "git_grep_max_count",
  },
  {
    re: /^grep\s+(.+)$/,
    skipOpts:
      /(?:^|\s)(?:-[A-Za-z]*[mcl][A-Za-z0-9]*|--max-count|--count|--files-with-matches|--version|-V|--help)(?:\s|=|$)/,
    build: (_cmd, rest) => `grep -m 80 ${rest}`,
    reason: "grep_max_count",
  },
  {
    re: /^git(?:\s+-C\s+\S+)?\s+log(?:\s+(.*))?$/,
    skipOpts: /(?:^|\s)(?:-n\S*|-\d+|--max-count(?:=\S*)?|--help|-h)(?:\s|$)/,
    build: (cmd) => insertFlagBeforeDashDash(cmd, "-n 40"),
    reason: "git_log_max_count",
  },
  {
    re: /^docker\s+compose\s+pull(?:\s+(.*))?$/,
    skipOpts: /(?:^|\s)(?:-q|--quiet|--help|-h)(?:\s|$)/,
    build: (cmd) => insertFlagBeforeDashDash(cmd, "-q"),
    reason: "docker_compose_pull_quiet",
  },
];

function isEligibleForRewrite(cmd) {
  if (!cmd || COMPLEX_SHELL_RE.test(cmd)) return false;
  return !REWRITE_BYPASS_RE.test(cmd);
}

function tryApplyRewriteRule(rule, cmd) {
  const m = rule.re.exec(cmd);
  if (!m) return undefined;
  const rest = m[1] || "";
  if (rule.skipOpts.test(extractOptionText(rest))) return null;
  return { command: rule.build(cmd, rest), reason: rule.reason };
}

export function rewriteNoisyCommand(rawCmd) {
  if (typeof rawCmd !== "string") return null;
  const cmd = rawCmd.trim();
  if (!isEligibleForRewrite(cmd)) return null;
  for (const rule of NOISY_REWRITE_RULES) {
    const res = tryApplyRewriteRule(rule, cmd);
    if (res !== undefined) return res;
  }
  return null;
}
