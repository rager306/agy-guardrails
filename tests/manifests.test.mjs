import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { stripBom } from "../scripts/guard-lib.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function assertStrictYamlFrontmatter(frontmatter, label) {
  const lines = frontmatter.split(/\r?\n/);
  let blockIndent = -1;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    if (blockIndent >= 0) {
      if (indent > blockIndent) continue;
      blockIndent = -1;
    }
    const kv = /^([ \t]*)([A-Za-z0-9_-]+):(?:[ \t]+(.*)|[ \t]*)$/.exec(line);
    if (!kv) continue;
    const key = kv[2];
    const rawVal = (kv[3] ?? "").trim();
    if (!rawVal) continue;
    if (/^[>|][+-]?\d*$/.test(rawVal) || /^[>|]\d+[+-]?$/.test(rawVal)) {
      blockIndent = kv[1].length;
      continue;
    }
    const isQuoted =
      (rawVal.startsWith('"') && rawVal.endsWith('"') && rawVal.length >= 2) ||
      (rawVal.startsWith("'") && rawVal.endsWith("'") && rawVal.length >= 2);
    if (isQuoted) continue;
    assert.equal(
      /:(?:\s|$)/.test(rawVal),
      false,
      `${label} frontmatter field "${key}" contains unquoted ":" followed by space/EOL (breaks strict YAML parsers such as agy 1.3.5); quote it or use ">-"`,
    );
    assert.equal(
      /\s#/.test(rawVal),
      false,
      `${label} frontmatter field "${key}" contains unquoted " #" (treated as YAML comment); quote it or use ">-"`,
    );
  }
}

test("plugin.json, hooks.json, biome.json, and SKILL.md adhere to 1x quota and cross-platform invariants", () => {
  const manifest = JSON.parse(stripBom(fs.readFileSync(path.join(ROOT, "plugin.json"), "utf8")));
  assert.equal(manifest.name, "agy-guardrails");
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
  assert.equal(fs.existsSync(path.join(ROOT, manifest.logo)), true);
  assert.equal(fs.existsSync(path.join(ROOT, "agents")), false, "Zero custom agents (1x quota invariant)");
  assert.equal(fs.existsSync(path.join(ROOT, "mcp_config.json")), false, "Zero MCP server baseline");
  assert.equal(fs.existsSync(path.join(ROOT, "rules")), false, "Zero always_on rules baseline");

  const skillPath = path.join(ROOT, "skills", "guardrails", "SKILL.md");
  const skillRaw = stripBom(fs.readFileSync(skillPath, "utf8"));
  assert.ok(Buffer.byteLength(skillRaw, "utf8") <= 24_000);
  const fmMatch = /^---\r?\n([\s\S]*?)\r?\n---/.exec(skillRaw);
  assert.ok(fmMatch, "Missing or unclosed YAML frontmatter in skills/guardrails/SKILL.md");
  assertStrictYamlFrontmatter(fmMatch[1], "skills/guardrails/SKILL.md");
  assert.throws(
    () => assertStrictYamlFrontmatter("name: demo\ndescription: A (CLI, WSL): breaks YAML", "fixture"),
    /unquoted ":"/,
  );
  assert.match(skillRaw, /^name:\s*guardrails\s*$/m);
  assert.match(skillRaw, /^compatibility:\s*.+/m);

  const hooksRaw = stripBom(fs.readFileSync(path.join(ROOT, "hooks.json"), "utf8"));
  assert.equal(hooksRaw.includes("$PLUGIN_ROOT"), false);
  // biome-ignore lint/suspicious/noTemplateCurlyInString: intentional check for disallowed placeholder
  assert.equal(hooksRaw.includes("${PLUGIN_ROOT}"), false);
  assert.equal(hooksRaw.includes("python3"), false);
  assert.equal(
    hooksRaw.includes(".agents"),
    false,
    "Hooks loader must not fall back to untrusted workspace .agents/plugins",
  );

  const biome = JSON.parse(stripBom(fs.readFileSync(path.join(ROOT, "biome.json"), "utf8")));
  assert.equal(
    biome.files.includes.some((p) => p.endsWith(".md")),
    false,
  );
});

test("hooks.json PreToolUse inline loader returns explicit decision:'allow' on hit passthrough and isolated miss (never {})", () => {
  const hooks = JSON.parse(stripBom(fs.readFileSync(path.join(ROOT, "hooks.json"), "utf8")));
  const cmd = hooks["agy-guardrails-pretool"].PreToolUse[0].hooks[0].command;

  // Hit path -> explicit allow
  const hit = spawnSync(cmd, {
    shell: true,
    input: JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "git status" } } }),
    encoding: "utf8",
    env: { ...process.env, PLUGIN_ROOT: ROOT },
    windowsHide: true,
  });
  assert.equal(hit.status, 0, hit.stderr);
  assert.deepEqual(JSON.parse(hit.stdout.trim()), { decision: "allow" });

  // Isolated miss -> MUST emit explicit {"decision":"allow"}, NEVER {} (Antigravity treats {} as deny)
  const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-miss-"));
  try {
    const miss = spawnSync(cmd, {
      shell: true,
      cwd: emptyDir,
      input: JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "git status" } } }),
      encoding: "utf8",
      env: {
        PATH: process.env.PATH,
        HOME: emptyDir,
        USERPROFILE: emptyDir,
        GEMINI_HOME: path.join(emptyDir, ".gemini"),
        PLUGIN_ROOT: path.join(emptyDir, "missing-1"),
        AGY_PLUGIN_ROOT: path.join(emptyDir, "missing-2"),
      },
      windowsHide: true,
    });
    assert.equal(miss.status, 0, miss.stderr);
    assert.deepEqual(JSON.parse(miss.stdout.trim()), { decision: "allow" });
  } finally {
    fs.rmSync(emptyDir, { recursive: true, force: true });
  }
});
