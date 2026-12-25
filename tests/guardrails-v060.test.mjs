import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { handlePreToolUse } from "../scripts/guard-hook.mjs";
import { loadStageLock } from "../scripts/guard-policy.mjs";
import { rewriteNoisyCommand } from "../scripts/guard-shell.mjs";

test("v0.6.0 bounds rg multi-file & wide-line spills with --max-count 20 --max-columns 240", () => {
  const rw = rewriteNoisyCommand("rg Needle src/");
  assert.equal(rw?.reason, "rg_max_count");
  assert.equal(rw?.command, "rg --max-count 20 --max-columns 240 --max-columns-preview Needle src/");
  assert.equal(rewriteNoisyCommand("rg --max-columns 120 Needle src/"), null);
  assert.equal(rewriteNoisyCommand("rg -M 120 Needle src/"), null);
});

test("v0.6.0 enforces opt-in .agents/.stage holdout write-locks on locked paths only", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-v060-"));
  try {
    fs.mkdirSync(path.join(tmp, ".agents"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "tests"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });

    // Without .agents/.stage -> null
    assert.equal(loadStageLock(tmp, {}), null);

    // JSON .agents/.stage locking holdout tests/ during green stage
    fs.writeFileSync(
      path.join(tmp, ".agents", ".stage"),
      JSON.stringify({ stage: "green", lockedPaths: ["^tests/"] }),
      "utf8",
    );
    const blocked = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: { name: "edit_file", args: { Path: path.join(tmp, "tests", "holdout.test.mjs"), Replacement: "ok" } },
      },
      {},
    );
    assert.equal(blocked.decision, "deny");
    assert.match(blocked.reason, /holdout\/locked path.*stage "green"/);

    // Unlocked src/ edits pass cleanly
    const allowed = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: {
          name: "edit_file",
          args: { Path: path.join(tmp, "src", "app.mjs"), Replacement: "export const a = 1;" },
        },
      },
      {},
    );
    assert.deepEqual(allowed, { decision: "allow" });

    // Plain-text .agents/.stage combined with .agents/guardrails.json stageLockedPaths
    fs.writeFileSync(path.join(tmp, ".agents", ".stage"), "green\n", "utf8");
    fs.writeFileSync(
      path.join(tmp, ".agents", "guardrails.json"),
      JSON.stringify({ stageLockedPaths: { green: ["^docs/spec/"] } }),
      "utf8",
    );
    const blockedSpec = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: { name: "write_file", args: { Path: path.join(tmp, "docs", "spec", "contract.md"), Content: "hi" } },
      },
      {},
    );
    assert.equal(blockedSpec.decision, "deny");
    assert.match(blockedSpec.reason, /stage "green"/);

    // Disabling deny-path must NOT mask stage-locked-path on an overlapping path
    fs.writeFileSync(
      path.join(tmp, ".agents", "guardrails.json"),
      JSON.stringify({
        denyPaths: ["^docs/spec/"],
        disabledRules: ["deny-path"],
        stageLockedPaths: { green: ["^docs/spec/"] },
      }),
      "utf8",
    );
    const stillBlocked = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: { name: "write_file", args: { Path: path.join(tmp, "docs", "spec", "contract.md"), Content: "hi" } },
      },
      {},
    );
    assert.equal(stillBlocked.decision, "deny");
    assert.match(stillBlocked.reason, /stage "green"/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
