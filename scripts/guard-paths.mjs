/**
 * Strict directory-segment boundary path normalization and prefix matching
 * for `agy-guardrails` (`denyPaths`, `exemptPaths`/`allowPaths`, `stageLockedPaths`).
 *
 * Ensures sibling directory prefixes (`plugins-evil/` vs `plugins/`,
 * `src-old/` vs `src/`) never false-match across POSIX and Windows (`/` vs `\`,
 * case-insensitivity, trailing slashes, and lexical `..` traversal).
 *
 * Segment-boundary path matching design inspired by
 * `Domush/antigravity-plugin-context-mode` (MIT License, Copyright (c) 2026
 * Phillip Webber), clean-room implemented in zero-dependency Node >= 20 ESM.
 */

import path from "node:path";
import { canonicalizePath, isWslUncPath } from "./guard-runtime.mjs";

const REGEX_META_RE = /[?*+^${}()|[\]]/;
const ESCAPED_REGEX_META_RE = /\\[.()[\]{}*+?^$|]/;
const WIN_DRIVE_RE = /^[A-Za-z]:[\\/]/;
const WIN_DRIVE_ROOT_RE = /^[A-Za-z]:\/$/;
const UNC_RAW_RE = /^(?:\\\\|\/\/)[^\\/]+[\\/][^\\/]+/;

function isCaseInsensitive(opts) {
  if (typeof opts?.caseInsensitive === "boolean") return opts.caseInsensitive;
  const plat = opts?.platform ?? process.platform;
  return plat === "win32";
}

function isWindowsLikeRawPath(raw) {
  if (WIN_DRIVE_RE.test(raw)) return true;
  return UNC_RAW_RE.test(raw);
}

function splitUncPrefix(slashPath) {
  const rest = slashPath.slice(2).replace(/\/+/g, "/");
  const parts = rest.split("/").filter(Boolean);
  if (parts.length >= 2) {
    return { root: `//${parts[0]}/${parts[1]}`, body: parts.slice(2), rooted: true };
  }
  return { root: "//", body: parts, rooted: true };
}

function splitPathPrefix(slashPath) {
  if (slashPath.startsWith("//")) return splitUncPrefix(slashPath);
  if (/^[A-Za-z]:\//.test(slashPath)) {
    const drive = `${slashPath.slice(0, 2)}/`;
    const body = slashPath.slice(3).replace(/\/+/g, "/").split("/").filter(Boolean);
    return { root: drive, body, rooted: true };
  }
  if (slashPath.startsWith("/")) {
    const body = slashPath.slice(1).replace(/\/+/g, "/").split("/").filter(Boolean);
    return { root: "/", body, rooted: true };
  }
  const body = slashPath.replace(/\/+/g, "/").split("/").filter(Boolean);
  return { root: "", body, rooted: false };
}

function applyParentSegment(stack, rooted) {
  if (stack.length > 0 && stack[stack.length - 1] !== "..") {
    stack.pop();
  } else if (!rooted) {
    stack.push("..");
  }
}

function resolveLexicalSegments(body, rooted) {
  const stack = [];
  for (const seg of body) {
    if (!seg || seg === ".") continue;
    if (seg === "..") applyParentSegment(stack, rooted);
    else stack.push(seg);
  }
  return stack;
}

function joinNormalizedParts(root, stack) {
  if (!root) return stack.join("/");
  if (root === "/" || WIN_DRIVE_ROOT_RE.test(root)) {
    return stack.length === 0 ? root : `${root}${stack.join("/")}`;
  }
  return stack.length === 0 ? root : `${root}/${stack.join("/")}`;
}

export function normalizePathForBoundary(rawPath, opts = {}) {
  const trimmed = String(rawPath ?? "").trim();
  if (!trimmed) return "";
  const slashPath = trimmed.replace(/\\/g, "/");
  const { root, body, rooted } = splitPathPrefix(slashPath);
  const resolved = joinNormalizedParts(root, resolveLexicalSegments(body, rooted));
  return isCaseInsensitive(opts) ? resolved.toLowerCase() : resolved;
}

export function isAbsoluteNormalizedPath(norm) {
  if (!norm) return false;
  return norm.startsWith("/") || WIN_DRIVE_RE.test(norm);
}

export function isLiteralPathRule(pattern) {
  if (typeof pattern !== "string") return false;
  const trimmed = pattern.trim();
  if (!trimmed) return false;
  if (REGEX_META_RE.test(trimmed)) return false;
  return !ESCAPED_REGEX_META_RE.test(trimmed);
}

function matchesAnchoredPrefix(target, prefix) {
  return target === prefix || target.startsWith(`${prefix}/`);
}

function matchesRelativeSegmentBoundary(target, prefix, anchoredRelative) {
  if (matchesAnchoredPrefix(target, prefix)) return true;
  if (anchoredRelative) return false;
  return target.endsWith(`/${prefix}`) || target.includes(`/${prefix}/`);
}

export function isPathWithinPrefix(targetPath, prefixPath, opts = {}) {
  const target = normalizePathForBoundary(targetPath, opts);
  const prefix = normalizePathForBoundary(prefixPath, opts);
  if (!target || !prefix) return false;
  if (prefix === "/") return target.startsWith("/");
  if (WIN_DRIVE_ROOT_RE.test(prefix)) return target.startsWith(prefix);
  if (isAbsoluteNormalizedPath(prefix)) return matchesAnchoredPrefix(target, prefix);
  return matchesRelativeSegmentBoundary(target, prefix, Boolean(opts.anchoredRelative));
}

export function computeRelativePathForBoundary(wsRoot, targetPath, opts = {}) {
  const normWs = normalizePathForBoundary(wsRoot, opts);
  const normTarget = normalizePathForBoundary(targetPath, opts);
  if (!normWs || !normTarget) return "";
  if (normTarget === normWs) return "";
  const wsPrefix = normWs.endsWith("/") ? normWs : `${normWs}/`;
  return normTarget.startsWith(wsPrefix) ? normTarget.slice(wsPrefix.length) : "";
}

function isInsideBaseDirRel(rel) {
  if (!rel || rel === "..") return false;
  if (rel.startsWith("../") || rel.startsWith("..\\")) return false;
  return !path.isAbsolute(rel);
}

function isWinWslPath(p) {
  return process.platform === "win32" && isWslUncPath(p);
}

function shouldUsePureLexicalPaths(raw, wsRoot, opts) {
  if (opts?.platform && opts.platform !== process.platform) return true;
  if (process.platform === "win32") return false;
  return isWindowsLikeRawPath(raw) || isWindowsLikeRawPath(wsRoot);
}

function addRelativeIfInside(relSet, baseDir, targetAbs) {
  const rel = path.relative(baseDir, targetAbs).replace(/\\/g, "/");
  if (isInsideBaseDirRel(rel)) relSet.add(rel);
}

function addHostCanonicalCandidates(absSet, relSet, raw, wsRoot) {
  if (isWinWslPath(raw)) return;
  const canon = canonicalizePath(raw);
  absSet.add(canon.replace(/\\/g, "/"));
  if (!wsRoot || isWinWslPath(wsRoot)) return;
  addRelativeIfInside(relSet, canonicalizePath(wsRoot), canon);
}

function addHostResolvedCandidates(absSet, relSet, raw, wsRoot) {
  const absResolved = path.resolve(raw);
  absSet.add(absResolved.replace(/\\/g, "/"));
  if (wsRoot) addRelativeIfInside(relSet, path.resolve(wsRoot), absResolved);
  addHostCanonicalCandidates(absSet, relSet, raw, wsRoot);
}

export function collectPathMatchCandidates(rawPath, wsRoot = "", opts = {}) {
  const raw = String(rawPath || "").trim();
  const absSet = new Set();
  const relSet = new Set();
  if (!raw) return { absCandidates: absSet, relCandidates: relSet };

  const normRaw = normalizePathForBoundary(raw, opts);
  if (isAbsoluteNormalizedPath(normRaw)) absSet.add(normRaw);
  else relSet.add(normRaw);

  if (wsRoot) {
    const lexRel = computeRelativePathForBoundary(wsRoot, raw, opts);
    if (lexRel) relSet.add(lexRel);
  }
  if (!shouldUsePureLexicalPaths(raw, wsRoot, opts)) {
    addHostResolvedCandidates(absSet, relSet, raw, wsRoot);
  }
  return { absCandidates: absSet, relCandidates: relSet };
}

function testRegexSafe(pat, text) {
  try {
    return new RegExp(pat, "i").test(text);
  } catch {
    return false;
  }
}

function anyCandidateWithinPrefix(candidateSet, normPat, opts) {
  for (const cand of candidateSet) {
    if (isPathWithinPrefix(cand, normPat, opts)) return true;
  }
  return false;
}

function matchesLiteralRuleAgainstCandidates(pat, candidates, opts) {
  const normPat = normalizePathForBoundary(pat, opts);
  if (!normPat) return false;
  if (isAbsoluteNormalizedPath(normPat)) {
    return anyCandidateWithinPrefix(candidates.absCandidates, normPat, opts);
  }
  if (candidates.relCandidates.size > 0) {
    return anyCandidateWithinPrefix(candidates.relCandidates, normPat, { ...opts, anchoredRelative: true });
  }
  return anyCandidateWithinPrefix(candidates.absCandidates, normPat, opts);
}

function anyCandidateMatchesRegex(candidateSet, pat) {
  for (const cand of candidateSet) {
    if (testRegexSafe(pat, cand)) return true;
  }
  return false;
}

function matchesRegexRuleAgainstCandidates(pat, candidates) {
  if (anyCandidateMatchesRegex(candidates.relCandidates, pat)) return true;
  return anyCandidateMatchesRegex(candidates.absCandidates, pat);
}

function matchesSinglePattern(pat, candidates, opts) {
  if (typeof pat !== "string" || !pat.trim()) return false;
  if (isLiteralPathRule(pat)) return matchesLiteralRuleAgainstCandidates(pat, candidates, opts);
  return matchesRegexRuleAgainstCandidates(pat, candidates);
}

export function matchesPathPattern(targetPath, pattern, wsRoot = "", opts = {}) {
  const raw = String(targetPath || "").trim();
  if (!raw) return false;
  return matchesSinglePattern(pattern, collectPathMatchCandidates(raw, wsRoot, opts), opts);
}

export function matchesAnyPathPattern(targetPath, patterns, wsRoot = "", opts = {}) {
  const raw = String(targetPath || "").trim();
  if (!raw || !Array.isArray(patterns)) return false;
  if (patterns.length === 0) return false;
  const candidates = collectPathMatchCandidates(raw, wsRoot, opts);
  for (const pat of patterns) {
    if (matchesSinglePattern(pat, candidates, opts)) return true;
  }
  return false;
}
