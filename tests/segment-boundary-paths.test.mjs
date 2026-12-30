import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { handlePreToolUse } from "../scripts/guard-hook.mjs";
import {
  isLiteralPathRule,
  isPathWithinPrefix,
  isSensitiveTargetPath,
  loadPolicy,
  normalizePathForBoundary,
} from "../scripts/guard-policy.mjs";

test("P2 normalizePathForBoundary and isPathWithinPrefix enforce directory-segment boundaries on POSIX and win32", () => {
  // Trailing slashes, duplicate slashes, and lexical traversal normalization
  assert.equal(normalizePathForBoundary("./plugins//sub/", { platform: "linux" }), "plugins/sub");
  assert.equal(normalizePathForBoundary("C:\\Work\\Plugins\\Sub\\", { platform: "win32" }), "c:/work/plugins/sub");
  assert.equal(
    normalizePathForBoundary("C:/Work/Plugins/../Plugins-Evil/a.js", { platform: "win32" }),
    "c:/work/plugins-evil/a.js",
  );
  assert.equal(
    normalizePathForBoundary("\\\\wsl.localhost\\Ubuntu\\home\\dev\\plugins\\", { platform: "win32" }),
    "//wsl.localhost/ubuntu/home/dev/plugins",
  );

  // Sibling prefixes MUST NEVER false-match
  assert.equal(isPathWithinPrefix("plugins-evil/index.js", "plugins", { platform: "linux" }), false);
  assert.equal(isPathWithinPrefix("plugins-evil/index.js", "plugins/", { platform: "linux" }), false);
  assert.equal(isPathWithinPrefix("my-plugins/index.js", "plugins", { platform: "linux" }), false);
  assert.equal(isPathWithinPrefix("src-old/app.mjs", "src", { platform: "linux" }), false);
  assert.equal(isPathWithinPrefix("src-old/app.mjs", "src/", { platform: "linux" }), false);
  assert.equal(isPathWithinPrefix("/opt/plugins-evil/a.js", "/opt/plugins", { platform: "linux" }), false);
  assert.equal(isPathWithinPrefix("/repo/plugins/../plugins-evil/a.js", "/repo/plugins", { platform: "linux" }), false);
  assert.equal(isPathWithinPrefix("/repo/Plugins/a.js", "/repo/plugins", { platform: "linux" }), false);

  // Valid segment matches on POSIX
  assert.equal(isPathWithinPrefix("plugins/index.js", "plugins", { platform: "linux" }), true);
  assert.equal(isPathWithinPrefix("plugins", "plugins/", { platform: "linux" }), true);
  assert.equal(isPathWithinPrefix("src/nested/app.mjs", "src/", { platform: "linux" }), true);
  assert.equal(isPathWithinPrefix("/opt/plugins/a.js", "/opt/plugins/", { platform: "linux" }), true);
  assert.equal(isPathWithinPrefix("/repo/src/../plugins/a.js", "/repo/plugins", { platform: "linux" }), true);

  // Windows slash variants, drive letters, UNC paths, and case-insensitivity (mocked win32)
  assert.equal(isPathWithinPrefix("C:\\Work\\Plugins-Evil\\a.js", "C:\\Work\\plugins", { platform: "win32" }), false);
  assert.equal(isPathWithinPrefix("C:\\Work\\src-old\\a.js", "src/", { platform: "win32" }), false);
  assert.equal(
    isPathWithinPrefix("C:\\Work\\plugins\\..\\plugins-evil\\a.js", "C:\\Work\\plugins", { platform: "win32" }),
    false,
  );
  assert.equal(isPathWithinPrefix("C:\\Work\\Plugins\\a.js", "c:/work/plugins/", { platform: "win32" }), true);
  assert.equal(isPathWithinPrefix("C:/Work/SRC/app.js", "src", { platform: "win32" }), true);
  assert.equal(
    isPathWithinPrefix(
      "\\\\wsl.localhost\\Ubuntu\\home\\dev\\plugins\\a.js",
      "\\\\wsl.localhost\\ubuntu\\home\\dev\\plugins",
      {
        platform: "win32",
      },
    ),
    true,
  );
  assert.equal(
    isPathWithinPrefix(
      "\\\\wsl.localhost\\Ubuntu\\home\\dev\\plugins-evil\\a.js",
      "\\\\wsl.localhost\\ubuntu\\home\\dev\\plugins",
      { platform: "win32" },
    ),
    false,
  );
});

test("P2 isSensitiveTargetPath enforces workspace-relative boundaries and mocked win32 paths without ancestor leakage", () => {
  // Literal vs regex rule classification
  assert.equal(isLiteralPathRule("plugins"), true);
  assert.equal(isLiteralPathRule("plugins/"), true);
  assert.equal(isLiteralPathRule("C:\\Work\\Secrets"), true);
  assert.equal(isLiteralPathRule("src\\secrets\\"), true);
  assert.equal(isLiteralPathRule("^secrets/"), false);
  assert.equal(isLiteralPathRule("(?:^|/)prod-secrets\\.json$"), false);
  assert.equal(isLiteralPathRule("(bad-group"), false);

  // Workspace nested inside an ancestor directory named "plugins" must NOT false-match relative "plugins"
  assert.equal(
    isSensitiveTargetPath("/workspace/plugins/my-app/src/index.js", ["plugins"], "/workspace/plugins/my-app", {
      platform: "linux",
    }),
    false,
  );
  assert.equal(
    isSensitiveTargetPath("/workspace/plugins/my-app/plugins-evil/index.js", ["plugins"], "/workspace/plugins/my-app", {
      platform: "linux",
    }),
    false,
  );
  assert.equal(
    isSensitiveTargetPath("/workspace/plugins/my-app/plugins/index.js", ["plugins"], "/workspace/plugins/my-app", {
      platform: "linux",
    }),
    true,
  );

  // Mocked win32 workspace + literal Windows rules
  const winWs = "C:\\Work\\App";
  const winRules = ["plugins\\", "src", "C:\\Work\\Secrets"];
  assert.equal(
    isSensitiveTargetPath("C:\\Work\\App\\plugins-evil\\a.js", winRules, winWs, { platform: "win32" }),
    false,
  );
  assert.equal(isSensitiveTargetPath("C:\\Work\\App\\src-old\\a.js", winRules, winWs, { platform: "win32" }), false);
  assert.equal(isSensitiveTargetPath("C:\\Work\\Secrets-Backup\\k.txt", winRules, winWs, { platform: "win32" }), false);
  assert.equal(isSensitiveTargetPath("C:\\Work\\App\\Plugins\\a.js", winRules, winWs, { platform: "win32" }), true);
  assert.equal(isSensitiveTargetPath("C:\\Work\\App\\SRC\\a.js", winRules, winWs, { platform: "win32" }), true);
  assert.equal(isSensitiveTargetPath("C:\\Work\\secrets\\k.txt", winRules, winWs, { platform: "win32" }), true);
});

test("P2 handlePreToolUse applies segment-boundary denyPaths, stageLockedPaths, and exemptPaths/allowPaths safely", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-p2-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  fs.mkdirSync(path.join(tmp, ".agents"), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, ".agents", "guardrails.json"),
    JSON.stringify({
      denyPaths: ["plugins", "src/", "C:\\Corp\\Locked"],
      exemptPaths: ["tests/fixtures"],
      allowPaths: ["samples/env-mocks/"],
    }),
    "utf8",
  );

  // Literal Windows backslash path in denyPaths must NOT trigger a bogus invalid-regex warning
  const policy = loadPolicy(tmp, {});
  assert.equal(policy.policyWarnings.length, 0, `Unexpected warnings: ${policy.policyWarnings.join("; ")}`);

  // Denied directories block exact/child targets, NEVER sibling directories
  const denyPlugin = handlePreToolUse(
    {
      workspacePaths: [tmp],
      toolCall: { name: "write_file", args: { Path: path.join(tmp, "plugins", "a.js"), Content: "ok" } },
    },
    {},
  );
  assert.equal(denyPlugin.decision, "deny");

  const allowSiblingPlugin = handlePreToolUse(
    {
      workspacePaths: [tmp],
      toolCall: { name: "write_file", args: { Path: path.join(tmp, "plugins-evil", "a.js"), Content: "ok" } },
    },
    {},
  );
  assert.deepEqual(allowSiblingPlugin, { decision: "allow" });

  const denySrc = handlePreToolUse(
    {
      workspacePaths: [tmp],
      toolCall: { name: "write_file", args: { Path: path.join(tmp, "src", "app.js"), Content: "ok" } },
    },
    {},
  );
  assert.equal(denySrc.decision, "deny");

  const allowSrcOld = handlePreToolUse(
    {
      workspacePaths: [tmp],
      toolCall: { name: "write_file", args: { Path: path.join(tmp, "src-old", "app.js"), Content: "ok" } },
    },
    {},
  );
  assert.deepEqual(allowSrcOld, { decision: "allow" });

  // exemptPaths and allowPaths exempt sensitive-file prompts on segment boundaries only
  const exemptEnv = handlePreToolUse(
    {
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: { Path: path.join(tmp, "tests", "fixtures", ".env"), Content: "PORT=3000" },
      },
    },
    {},
  );
  assert.deepEqual(exemptEnv, { decision: "allow" });

  const allowAliasEnv = handlePreToolUse(
    {
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: { Path: path.join(tmp, "samples", "env-mocks", ".env"), Content: "PORT=3000" },
      },
    },
    {},
  );
  assert.deepEqual(allowAliasEnv, { decision: "allow" });

  const siblingNotExempt = handlePreToolUse(
    {
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: { Path: path.join(tmp, "tests", "fixtures-evil", ".env"), Content: "PORT=3000" },
      },
    },
    {},
  );
  assert.equal(siblingNotExempt.decision, "force_ask");
  assert.match(siblingNotExempt.reason, /sensitive credential\/env file/);

  // exemptPaths MUST NEVER bypass secret leak blocking
  const fakeToken = ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("");
  const secretStillBlocked = handlePreToolUse(
    {
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: { Path: path.join(tmp, "tests", "fixtures", "creds.txt"), Content: `TOKEN=${fakeToken}\n` },
      },
    },
    {},
  );
  assert.equal(secretStillBlocked.decision, "deny");
  assert.match(secretStillBlocked.reason, /Blocked secret leak/);
});
