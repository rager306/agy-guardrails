import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { handlePreToolUse } from "../scripts/guard-hook.mjs";
import { isSafeScratchRmCommand } from "../scripts/guard-shell.mjs";

test("v0.5.0 skips dirty-file-overwrite on untracked files while preserving shrink and tracked-file checks", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-v050-"));
  try {
    spawnSync("git", ["init"], { cwd: tmp, windowsHide: true });
    spawnSync("git", ["config", "user.email", "test@example.com"], { cwd: tmp, windowsHide: true });
    spawnSync("git", ["config", "user.name", "Test"], { cwd: tmp, windowsHide: true });

    const untracked = path.join(tmp, "draft.mjs");
    const lines20 = Array.from({ length: 20 }, (_, i) => `export const x${i} = ${i};`).join("\n");
    fs.writeFileSync(untracked, lines20, "utf8");

    const okRes = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: {
          name: "write_file",
          args: { Path: untracked, Overwrite: true, Content: `${lines20}\n// updated\n` },
        },
      },
      {},
    );
    assert.deepEqual(okRes, { decision: "allow" });

    const shrinkRes = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: { name: "write_file", args: { Path: untracked, Overwrite: true, Content: "export const x0 = 0;\n" } },
      },
      {},
    );
    assert.equal(shrinkRes.decision, "force_ask");
    assert.match(shrinkRes.reason, /large-shrink-overwrite/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v0.5.0 allows scoped /tmp scratch rm -rf and keeps dangerous deletions at force_ask", () => {
  assert.equal(isSafeScratchRmCommand("rm -rf /tmp/agy-build-cache"), true);
  assert.deepEqual(
    handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: "rm -rf /tmp/agy-build-cache" } } }, {}),
    { decision: "allow" },
  );

  for (const dangerous of [
    "rm -rf /tmp",
    "rm -rf /tmp/",
    "rm -rf /tmp/*",
    "rm -rf /tmp/ok/../etc",
    "rm -rf /tmp/ab",
    "rm -rf /tmp/agy-ok ./build",
    "rm -rf /tmp/agy-ok && rm -rf ./build",
  ]) {
    assert.equal(isSafeScratchRmCommand(dangerous), false);
    const res = handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: dangerous } } }, {});
    assert.equal(res.decision, "force_ask", `Command must remain force_ask: ${dangerous}`);
  }

  // Cross-platform symlink/junction escape under scratch tmp root must stay rejected
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-sym-sandbox-"));
  const fakeTmp = path.join(sandbox, "tmp");
  const outsideSandboxDir = path.join(sandbox, "outside");
  const linkName = `agy-guard-sym-${process.pid}-${Date.now()}`;
  const sandboxLink = path.join(fakeTmp, linkName);
  try {
    fs.mkdirSync(fakeTmp, { recursive: true });
    fs.mkdirSync(outsideSandboxDir, { recursive: true });
    fs.symlinkSync(outsideSandboxDir, sandboxLink, process.platform === "win32" ? "junction" : "dir");
    assert.equal(isSafeScratchRmCommand("rm -rf /tmp/safe-build-dir", { tmpBase: fakeTmp }), true);
    for (const symCmd of [`rm -rf /tmp/${linkName}/`, `rm -rf /tmp/${linkName}/sub`]) {
      assert.equal(
        isSafeScratchRmCommand(symCmd, { tmpBase: fakeTmp }),
        false,
        `Symlink escape must be rejected: ${symCmd}`,
      );
    }
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
  }

  // Live POSIX /tmp symlink escape end-to-end check through handlePreToolUse
  if (process.platform !== "win32" && fs.existsSync("/tmp")) {
    const outsideDir = fs.mkdtempSync(path.join(os.homedir(), ".agy-guard-sym-outside-"));
    const linkPath = path.join("/tmp", `agy-guard-sym-${process.pid}-${Date.now()}`);
    try {
      fs.symlinkSync(outsideDir, linkPath, "dir");
      for (const symCmd of [`rm -rf ${linkPath}/`, `rm -rf ${linkPath}/sub`]) {
        assert.equal(isSafeScratchRmCommand(symCmd), false, `Symlink escape must be rejected: ${symCmd}`);
        const res = handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: symCmd } } }, {});
        assert.equal(res.decision, "force_ask");
      }
    } finally {
      fs.rmSync(linkPath, { force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  }
});
