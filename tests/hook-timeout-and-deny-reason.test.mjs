import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { handlePreToolUse } from "../scripts/guard-hook.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("hooks.json PreToolUse timeout is >= 10s to avoid fail-open cold-start timeouts and every deny emits a non-empty reason", () => {
  const hooks = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "hooks.json"), "utf8"));
  const timeout = hooks["agy-guardrails-pretool"].PreToolUse[0].hooks[0].timeout;
  assert.ok(timeout >= 10, `expected PreToolUse timeout >= 10s, got ${timeout}`);

  const env = { AGY_GUARDRAILS_MODE: "enforce", AGY_GUARDRAILS_AUDIT: "0" };
  const pemBlock = handlePreToolUse(
    {
      cwd: REPO_ROOT,
      toolCall: {
        name: "write_file",
        args: {
          Path: "secret.pem",
          Content: ["-----BEGIN", "PRIVATE KEY-----\nMIIE..."].join(" "),
        },
      },
    },
    env,
  );
  assert.equal(pemBlock.decision, "deny");
  assert.ok(typeof pemBlock.reason === "string" && pemBlock.reason.trim().length > 0);
});
