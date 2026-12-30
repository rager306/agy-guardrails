import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { getGuardrailsStatus } from "../scripts/guard-cli.mjs";
import { handlePreToolUseAsync } from "../scripts/guard-hook.mjs";
import { loadPolicy } from "../scripts/guard-policy.mjs";
import { appendAuditEvent } from "../scripts/guard-runtime.mjs";

test("loadPolicy and getGuardrailsStatus surface warnings on malformed regexes and invalid enum values", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-policy-warn-"));
  fs.mkdirSync(path.join(tmp, ".agents"), { recursive: true });
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  fs.writeFileSync(
    path.join(tmp, ".agents", "guardrails.json"),
    JSON.stringify({
      mode: "bogus-mode",
      profile: "ultra-invalid",
      denyCommands: ["[unclosed-regex"],
      denyPaths: ["(bad-group"],
    }),
  );

  const policy = loadPolicy(tmp, {});
  assert.equal(policy.mode, "enforce");
  assert.equal(policy.profile, "standard");
  assert.equal(policy.policyWarnings.length, 4);
  assert.ok(policy.policyWarnings.some((w) => w.includes('Invalid mode="bogus-mode"')));
  assert.ok(policy.policyWarnings.some((w) => w.includes("Invalid regex in denyCommands")));

  const status = getGuardrailsStatus(tmp, { env: {}, homeDir: tmp });
  assert.ok(status.warnings.length >= 4);
});

test("handlePreToolUseAsync logs 240-char redacted audit targets and decisionGate fallbackFrom/error", async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-audit-240-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const auditPath = path.join(tmp, "audit.jsonl");

  const longPrefix = `echo ${"a".repeat(90)} && `;
  const cmd = `${longPrefix}rm -rf /etc/important-target-dir`;
  let calls = 0;
  const cascadeFetch = async () => {
    calls += 1;
    if (calls === 1) return new Response(JSON.stringify({ error: { message: "429" } }), { status: 429 });
    return new Response(
      JSON.stringify({
        answers: {
          is_benign_false_positive: { noul: 0.1 },
          is_destructive_or_injection: { noul: 0.3 },
          risk_level: { score: 0.5 },
        },
      }),
      { status: 200 },
    );
  };

  const env = {
    PLUGIN_DATA: tmp,
    AGY_GUARDRAILS_AUDIT_LOG: auditPath,
    AGY_GUARDRAILS_DECISION_GATE: "on",
    GEMINI_API_KEY: "mock-key",
  };
  await handlePreToolUseAsync({ toolCall: { name: "run_command", args: { CommandLine: cmd } }, cwd: tmp }, env, {
    homeDir: tmp,
    fetchFn: cascadeFetch,
  });

  const lines = fs
    .readFileSync(auditPath, "utf8")
    .trim()
    .split(/\r?\n/)
    .map((l) => JSON.parse(l));
  assert.equal(lines.length, 1);
  assert.ok(
    lines[0].target.includes("rm -rf /etc/important-target-dir"),
    "240-char target should preserve rm -rf tail",
  );
  assert.equal(lines[0].decisionGate.model, "gemini-decision-1");
  assert.equal(lines[0].decisionGate.fallbackFrom, "gemini-decision-2");
});

test("appendAuditEvent skips rotation cleanly when .audit-trim.lock is actively held", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-trim-lock-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const auditPath = path.join(tmp, "audit.jsonl");
  const lockPath = `${auditPath}.trim.lock`;

  const entry = `${JSON.stringify({ ts: "2026-12-30T00:00:00Z", ruleId: "test", target: "x".repeat(120) })}\n`;
  fs.writeFileSync(auditPath, entry.repeat(30), "utf8");
  fs.writeFileSync(lockPath, "", "utf8");
  const beforeSize = fs.statSync(auditPath).size;

  const ok = appendAuditEvent(
    auditPath,
    { ts: "2026-12-30T00:00:01Z", ruleId: "new" },
    { maxBytes: 1024, keepLines: 5 },
  );
  assert.equal(ok, true);
  assert.ok(fs.statSync(auditPath).size > beforeSize, "active trim lock must prevent concurrent rotation");
  fs.unlinkSync(lockPath);
});
