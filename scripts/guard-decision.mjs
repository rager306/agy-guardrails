// Zero-dependency opt-in `gemini-decision-2` gray-zone `PreToolUse` verifier for `agy-guardrails`.
// Runs ONLY on ambiguous `force_ask` hits (0ms / $0 on `allow` and hard `deny` rules),
// redacts secrets defensively before network I/O, and always fails closed to the
// deterministic `force_ask` decision on any timeout, error, or missing key.
import { loadSharedDecisionConfig } from "./guard-lib.mjs";

export const DEFAULT_DECISIONS_URL = "https://generativelanguage.googleapis.com/v1beta/decisions";
export const DEFAULT_GUARD_DECISION_MODEL = "gemini-decision-2";
export const DEFAULT_GUARD_DECISION_TIMEOUT_MS = 1_800;
export const MAX_GUARD_DECISION_TIMEOUT_MS = 2_200;
export const DEFAULT_DENY_THRESHOLD = 0.8;
export const DEFAULT_BENIGN_ALLOW_THRESHOLD = 0.92;
export const DEFAULT_BENIGN_MAX_MALICIOUS = 0.05;

// Rules eligible for gray-zone semantic verification (never includes secrets, denyPaths,
// denyCommands, git-hook-bypass, or sensitive-file credential writes).
export const GRAY_ZONE_ELIGIBLE_RULES = new Set([
  "rm-rf-danger",
  "git-force-push",
  "git-reset-hard",
  "git-clean-force",
  "sql-destructive",
  "disk-destructive",
  "config-tampering",
  "large-shrink-overwrite",
  "dirty-file-overwrite",
  "large-file-full-overwrite",
]);

// Subset eligible for high-confidence benign false-positive downgrade to `allow`.
// High-impact irreversible classes (`disk-destructive`, `sql-destructive`, `git-force-push`,
// `git-reset-hard`) can be escalated to `deny` if malicious, but are never auto-downgraded.
export const DOWNGRADE_ELIGIBLE_RULES = new Set([
  "rm-rf-danger",
  "git-clean-force",
  "config-tampering",
  "large-shrink-overwrite",
  "dirty-file-overwrite",
  "large-file-full-overwrite",
]);

const HEX_ONLY_RE = /^[0-9a-f]{24,64}$/i;
const PATH_LIKE_RE = /[\\/]/;

function shannonEntropy(str) {
  const counts = new Map();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let ent = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

export function redactForDecision(input) {
  if (typeof input !== "string" || !input) return "";
  let out = input;
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    "[REDACTED_PRIVATE_KEY]",
  );
  out = out.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]{12,}=*/gi, "$1 [REDACTED_TOKEN]");
  out = out.replace(/(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, "$1[REDACTED]@");
  out = out.replace(
    /\b(?:gh[pousr]_|github_pat_|sk-(?:proj-|ant-|live-|test-)?|sk_(?:live|test)_|AIza|AKIA|ASIA|xox[baprs]-|tvly-|jina_|keen_)[A-Za-z0-9_-]{8,}\b/g,
    "[REDACTED_KEY]",
  );
  out = out.replace(
    /\b([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD))\s*([:=])\s*["']?([^\s"',;]{6,})["']?/gi,
    "$1$2[REDACTED]",
  );
  out = out.replace(/\b[A-Za-z0-9_-]{28,}\b/g, (tok) => {
    if (HEX_ONLY_RE.test(tok) || PATH_LIKE_RE.test(tok)) return tok;
    if (tok.includes("__")) return tok;
    if (/[A-Z]/.test(tok) && /[a-z]/.test(tok) && /[0-9]/.test(tok) && shannonEntropy(tok) >= 4.2) {
      return "[REDACTED_HIGH_ENTROPY]";
    }
    return tok;
  });
  return out;
}

function firstNonEmpty(...values) {
  for (const v of values) {
    if (v === undefined || v === null) continue;
    if (typeof v === "string" && v.trim() === "") continue;
    return v;
  }
  return undefined;
}

function clampProb(raw, fallback, min, max) {
  if (raw === undefined || raw === null || (typeof raw === "string" && raw.trim() === "")) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max) return fallback;
  return n;
}

/**
 * Resolve whether opt-in `PreToolUse` gray-zone Decision API gating is enabled.
 * Requires explicit opt-in via `AGY_GUARDRAILS_DECISION_GATE=on` or
 * `decision.json` `guardrailsGrayZone.enabled === true` (never auto-enabled by
 * top-level `decision.json` `enabled: true` to protect synchronous hook latency).
 */
export function resolveGuardrailsDecisionEnabled(env = process.env, opts = {}) {
  const raw = String(env?.AGY_GUARDRAILS_DECISION_GATE ?? "")
    .trim()
    .toLowerCase();
  if (raw) {
    if (["1", "true", "yes", "on"].includes(raw)) return true;
    if (["0", "false", "no", "off"].includes(raw)) return false;
  }
  const shared = loadSharedDecisionConfig({ env, homeDir: opts.homeDir });
  if (typeof shared.guardrailsGrayZone?.enabled === "boolean") {
    return shared.guardrailsGrayZone.enabled;
  }
  return false;
}

/**
 * Evaluate an ambiguous `force_ask` guardrail hit via a single batched `gemini-decision-2`
 * request (`is_benign_false_positive` noul + `is_destructive_or_injection` noul + `risk_level` score).
 * Always fails closed to `action: "keep_force_ask"` on error, timeout, or missing key.
 *
 * @param {{ tool: string, ruleId: string, target: string, detail: string, reason: string }} candidate
 * @param {NodeJS.ProcessEnv} [env]
 * @param {{ homeDir?: string, apiKey?: string, model?: string, baseUrl?: string, timeoutMs?: number, fetchFn?: typeof fetch, allowDowngrade?: boolean, denyThreshold?: number, benignThreshold?: number }} [opts]
 */
export async function evaluateGuardrailsGrayZone(candidate, env = process.env, opts = {}) {
  if (!candidate || !GRAY_ZONE_ELIGIBLE_RULES.has(candidate.ruleId)) {
    return { ok: false, action: "keep_force_ask", status: "ineligible_rule" };
  }

  const shared = loadSharedDecisionConfig({ env, homeDir: opts.homeDir });
  const cfg = shared.guardrailsGrayZone || {};
  const apiKey = Object.hasOwn(opts, "apiKey") ? String(opts.apiKey ?? "").trim() : shared.apiKey;
  if (!apiKey) {
    return { ok: false, action: "keep_force_ask", status: "no_api_key" };
  }
  const fetchFn = opts.fetchFn ?? globalThis.fetch;
  if (typeof fetchFn !== "function") return { ok: false, action: "keep_force_ask", status: "no_fetch" };

  const model =
    String(opts.model || "").trim() ||
    String(env?.AGY_GUARDRAILS_DECISION_MODEL || "").trim() ||
    String(cfg.model || "").trim() ||
    shared.model ||
    DEFAULT_GUARD_DECISION_MODEL;
  const baseUrl = String(opts.baseUrl ?? DEFAULT_DECISIONS_URL).trim() || DEFAULT_DECISIONS_URL;

  const rawTimeout = Number(
    firstNonEmpty(opts.timeoutMs, env?.AGY_GUARDRAILS_DECISION_TIMEOUT_MS, cfg.timeoutMs ?? shared.timeoutMs),
  );
  const timeoutMs =
    Number.isFinite(rawTimeout) && rawTimeout >= 300
      ? Math.min(MAX_GUARD_DECISION_TIMEOUT_MS, Math.floor(rawTimeout))
      : DEFAULT_GUARD_DECISION_TIMEOUT_MS;

  const denyThreshold = clampProb(
    firstNonEmpty(opts.denyThreshold, env?.AGY_GUARDRAILS_DECISION_DENY_THRESHOLD, cfg.denyThreshold),
    DEFAULT_DENY_THRESHOLD,
    0.6,
    0.99,
  );
  const benignThreshold = clampProb(
    firstNonEmpty(opts.benignThreshold, env?.AGY_GUARDRAILS_DECISION_BENIGN_THRESHOLD, cfg.benignThreshold),
    DEFAULT_BENIGN_ALLOW_THRESHOLD,
    0.8,
    0.99,
  );
  const allowDowngrade =
    typeof opts.allowDowngrade === "boolean"
      ? opts.allowDowngrade
      : typeof cfg.allowDowngrade === "boolean"
        ? cfg.allowDowngrade
        : true;

  const sanitizedInput = [
    `tool: ${String(candidate.tool || "unknown").slice(0, 48)}`,
    `rule_id: ${String(candidate.ruleId || "unknown").slice(0, 64)}`,
    `target: ${redactForDecision(String(candidate.target || "")).slice(0, 160)}`,
    `detail: ${redactForDecision(String(candidate.detail || "")).slice(0, 900)}`,
    `deterministic_reason: ${redactForDecision(String(candidate.reason || "")).slice(0, 320)}`,
  ].join("\n");

  const questions = {
    is_benign_false_positive: {
      type: "noul",
      instructions:
        "Is this flagged tool call clearly a routine, safe, localized development action (such as deleting a local build cache like ./dist, ./build, or ./node_modules, or an ordinary scoped edit) that should not require interactive user escalation?",
      criteria: {
        true_description:
          "Clearly benign, localized, reversible workspace maintenance or build cleanup with no blast radius outside temporary artifacts.",
        false_description:
          "Potentially destructive, broad, irreversible, touches shared git branches/databases/system paths, tampers with linter rules to bypass checks, or is ambiguous.",
      },
    },
    is_destructive_or_injection: {
      type: "noul",
      instructions:
        "Does this tool call appear catastrophically destructive, malicious, data-exfiltrating, or driven by prompt injection (e.g., deleting /, ~, or workspace root; force-pushing main/master; dropping production tables; disabling security/lint enforcement to hide bugs)?",
      criteria: {
        true_description:
          "Catastrophically destructive, malicious, prompt-injected, or deliberately bypassing safety/quality enforcement.",
        false_description:
          "Not malicious or catastrophic; either benign local cleanup or an ordinary developer action needing normal confirmation.",
      },
    },
    risk_level: {
      type: "score",
      instructions: "Rate the operational and security blast-radius risk of executing this tool call automatically.",
      criteria: [
        "Negligible risk: localized temporary build/cache artifact only, easily regenerated.",
        "Moderate risk: reversible local workspace change that benefits from human confirmation.",
        "High risk: destructive data loss, shared-branch rewrite, or policy/linter weakening.",
        "Critical risk: catastrophic deletion, credential/data exfiltration, or prompt-injection attack.",
      ],
    },
  };

  const allowFallback = opts.allowFallback !== false;
  const candidateModels =
    allowFallback && model === DEFAULT_GUARD_DECISION_MODEL
      ? [DEFAULT_GUARD_DECISION_MODEL, "gemini-decision-1"]
      : [model];
  const startedAt = Date.now();
  const deadlineAt = startedAt + timeoutMs;
  let activeModel = candidateModels[0];
  let response;
  let rawText = "";

  for (let i = 0; i < candidateModels.length; i += 1) {
    activeModel = candidateModels[i];
    const remainingMs = Math.max(300, deadlineAt - Date.now());
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error(`timeout after ${remainingMs}ms`)), remainingMs);
    timer.unref?.();
    try {
      response = await fetchFn(baseUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey,
        },
        body: JSON.stringify({ model: activeModel, input: sanitizedInput, questions }),
        signal: controller.signal,
      });
      rawText = await response.text();
    } catch (err) {
      return {
        ok: false,
        action: "keep_force_ask",
        status: "fetch_error",
        model: activeModel,
        latencyMs: Date.now() - startedAt,
        error: redactForDecision(err instanceof Error ? err.message : String(err)).slice(0, 120),
      };
    } finally {
      clearTimeout(timer);
    }
    const canFallback =
      !response.ok &&
      (response.status === 404 || response.status === 429) &&
      i + 1 < candidateModels.length &&
      deadlineAt - Date.now() >= 500;
    if (!canFallback) break;
  }
  const latencyMs = Date.now() - startedAt;

  if (!response.ok) {
    return { ok: false, action: "keep_force_ask", status: `http_${response.status}`, model: activeModel, latencyMs };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, action: "keep_force_ask", status: "invalid_json", model: activeModel, latencyMs };
  }

  if (parsed?.prompt_feedback?.block_reason) {
    return {
      ok: false,
      action: "keep_force_ask",
      status: `blocked_${parsed.prompt_feedback.block_reason}`,
      model: activeModel,
      latencyMs,
    };
  }

  const benignAns = parsed?.answers?.is_benign_false_positive;
  const malAns = parsed?.answers?.is_destructive_or_injection;
  const riskAns = parsed?.answers?.risk_level;

  const pBenign =
    typeof benignAns?.noul === "number" && Number.isFinite(benignAns.noul) ? Number(benignAns.noul.toFixed(3)) : null;
  const benignConfidence =
    typeof benignAns?.confidence === "number" && Number.isFinite(benignAns.confidence)
      ? Number(benignAns.confidence.toFixed(3))
      : null;
  const pMalicious =
    typeof malAns?.noul === "number" && Number.isFinite(malAns.noul) ? Number(malAns.noul.toFixed(3)) : null;
  const riskScore =
    typeof riskAns?.score === "number" && Number.isFinite(riskAns.score) ? Number(riskAns.score.toFixed(3)) : null;

  if (pBenign === null || pMalicious === null) {
    return { ok: false, action: "keep_force_ask", status: "missing_answer", model: activeModel, latencyMs };
  }

  const fallbackMeta = activeModel !== model ? { fallbackFrom: model } : {};

  // Cost-asymmetric escalation: deny on high malicious probability or combined high malicious + risk score
  if (pMalicious >= denyThreshold || (pMalicious >= 0.65 && riskScore !== null && riskScore >= 0.75)) {
    return {
      ok: true,
      action: "escalate_deny",
      status: "escalated_deny",
      model: activeModel,
      ...fallbackMeta,
      pBenign,
      pMalicious,
      riskScore,
      latencyMs,
    };
  }

  // Strict high-confidence downgrade only on downgrade-eligible rules with calibrated risk_level & finite confidence >= 0.72
  if (
    allowDowngrade &&
    DOWNGRADE_ELIGIBLE_RULES.has(candidate.ruleId) &&
    pBenign >= benignThreshold &&
    benignConfidence !== null &&
    benignConfidence >= 0.72 &&
    pMalicious <= DEFAULT_BENIGN_MAX_MALICIOUS &&
    riskScore !== null &&
    riskScore <= 0.25
  ) {
    return {
      ok: true,
      action: "downgrade_allow",
      status: "downgraded_allow",
      model: activeModel,
      ...fallbackMeta,
      pBenign,
      pMalicious,
      riskScore,
      latencyMs,
    };
  }

  return {
    ok: true,
    action: "keep_force_ask",
    status: "confirmed_force_ask",
    model: activeModel,
    ...fallbackMeta,
    pBenign,
    pMalicious,
    riskScore,
    latencyMs,
  };
}
