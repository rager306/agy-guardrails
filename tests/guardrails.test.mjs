import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { getGuardrailsStatus, loadExtraRules, parseCliArgs, scanWorkspace } from "../scripts/guard-cli.mjs";
import { handlePreToolUse } from "../scripts/guard-hook.mjs";
import { isSensitiveTargetPath, loadPolicy, rewriteNoisyCommand, scanTextForSecrets } from "../scripts/guard-lib.mjs";

test("secret leak gate blocks PEM headers and provider tokens while honoring scoped guardrails-ignore", () => {
  const fakeTok = ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("");
  const pemHdr = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");

  assert.equal(scanTextForSecrets(`const tok = "${fakeTok}";`).length, 1);
  assert.equal(scanTextForSecrets(`const tok = "${fakeTok}"; // guardrails-ignore(provider-token)`).length, 0);
  assert.equal(scanTextForSecrets(`const tok = "${fakeTok}"; // guardrails-ignore(other-rule)`).length, 1);
  assert.equal(scanTextForSecrets(pemHdr).length, 1);

  const deniedWrite = handlePreToolUse(
    { toolCall: { name: "write_file", args: { Path: "a.js", Content: `const k = "${fakeTok}";` } } },
    {},
  );
  assert.equal(deniedWrite.decision, "deny");
  assert.match(deniedWrite.reason, /provider-token/);

  const deniedCmd = handlePreToolUse(
    { toolCall: { name: "run_command", args: { CommandLine: `curl -H "Authorization: Bearer ${fakeTok}XYZ"` } } },
    {},
  );
  assert.equal(deniedCmd.decision, "deny");

  // audit & off modes pass through with explicit decision:"allow"
  assert.deepEqual(
    handlePreToolUse(
      { toolCall: { name: "write_file", args: { Path: "a.js", Content: `const k = "${fakeTok}";` } } },
      { AGY_GUARDRAILS_MODE: "audit" },
    ),
    { decision: "allow" },
  );
});

test("sensitive files and destructive commands escalate to force_ask while safe calls allow/overwrite", () => {
  assert.equal(isSensitiveTargetPath("/repo/.env"), true);
  assert.equal(isSensitiveTargetPath("/repo/.env.production"), true);
  assert.equal(isSensitiveTargetPath("/repo/.env.example"), false);
  assert.equal(isSensitiveTargetPath("/repo/certs/server.pem"), true);

  const envWrite = handlePreToolUse(
    { toolCall: { name: "write_file", args: { Path: "/repo/.env.local", Content: "PORT=3000" } } },
    {},
  );
  assert.equal(envWrite.decision, "force_ask");

  const rmCmd = handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./build" } } }, {});
  assert.equal(rmCmd.decision, "force_ask");
  assert.match(rmCmd.reason, /rm-rf-danger/);

  const pushForce = handlePreToolUse(
    { toolCall: { name: "run_command", args: { CommandLine: "git push origin main --force" } } },
    {},
  );
  assert.equal(pushForce.decision, "force_ask");
  assert.match(pushForce.reason, /git-force-push/);

  // Conservative noisy-command overwrite
  assert.equal(rewriteNoisyCommand("gh run watch 123")?.command, "gh run watch 123 --compact");
  assert.equal(rewriteNoisyCommand("rg foo src/")?.command, "rg --max-count 80 foo src/");
  assert.equal(rewriteNoisyCommand("rg -c foo src/"), null);
  assert.equal(rewriteNoisyCommand("rg foo src/ | head -n 20"), null);

  assert.deepEqual(
    handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: "gh run watch 42" } } }, {}),
    { decision: "allow", overwrite: { CommandLine: "gh run watch 42 --compact" } },
  );
  assert.deepEqual(
    handlePreToolUse(
      { toolCall: { name: "run_command", args: { CommandLine: "gh run watch 42" } } },
      { AGY_GUARDRAILS_REWRITE: "0" },
    ),
    { decision: "allow" },
  );

  // Audit mode must NOT rewrite; passDecision:"ask" must be preserved on rewrite
  assert.deepEqual(
    handlePreToolUse(
      { toolCall: { name: "run_command", args: { CommandLine: "gh run watch 42" } } },
      { AGY_GUARDRAILS_MODE: "audit" },
    ),
    { decision: "allow" },
  );
  assert.deepEqual(
    handlePreToolUse(
      { toolCall: { name: "run_command", args: { CommandLine: "gh run watch 42" } } },
      { AGY_GUARDRAILS_PASS_DECISION: "ask" },
    ),
    { decision: "ask", overwrite: { CommandLine: "gh run watch 42 --compact" } },
  );

  // Secret deny takes precedence over sensitive-file force_ask; disk-destructive & git -C & quoted benign commands
  const pemHdr = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
  const secretIntoEnv = handlePreToolUse(
    { toolCall: { name: "write_file", args: { Path: "/repo/.env/.", Content: pemHdr } } },
    {},
  );
  assert.equal(secretIntoEnv.decision, "deny");
  assert.equal(
    handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: "dd if=/dev/zero of=/dev/sda" } } }, {})
      .decision,
    "force_ask",
  );
  assert.equal(
    handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: "format C: /Q" } } }, {}).decision,
    "force_ask",
  );
  assert.equal(
    handlePreToolUse(
      { toolCall: { name: "run_command", args: { CommandLine: "git -C /repo push origin main --force" } } },
      {},
    ).decision,
    "force_ask",
  );
  assert.equal(
    handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: 'rg "DROP TABLE" tests/' } } }, {})
      .decision,
    "allow",
  );
});

test("anti-clobber escalates large-shrink and git-dirty overwrites to force_ask", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-clobber-"));
  try {
    const file = path.join(tmp, "app.mjs");
    fs.writeFileSync(file, Array.from({ length: 20 }, (_, i) => `export const v${i} = ${i};`).join("\n"), "utf8");

    // Large shrink (>50% drop) -> force_ask
    const shrinkRes = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: { name: "write_file", args: { Path: file, Overwrite: true, Content: "export const v0 = 0;\n" } },
      },
      {},
    );
    assert.equal(shrinkRes.decision, "force_ask");
    assert.match(shrinkRes.reason, /large-shrink-overwrite/);

    // Empty-content overwrite (100% truncation) must also trigger anti-clobber
    const emptyTruncRes = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: { name: "write_file", args: { Path: file, Overwrite: true, Content: "" } },
      },
      {},
    );
    assert.equal(emptyTruncRes.decision, "force_ask");
    assert.match(emptyTruncRes.reason, /large-shrink-overwrite/);

    // Same-size overwrite in non-git dir -> allow
    const safeRes = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: {
          name: "write_file",
          args: {
            Path: file,
            Overwrite: true,
            Content: Array.from({ length: 18 }, (_, i) => `export const v${i} = ${i};`).join("\n"),
          },
        },
      },
      {},
    );
    assert.deepEqual(safeRes, { decision: "allow" });

    // Git-dirty overwrite -> force_ask
    spawnSync("git", ["init"], { cwd: tmp, windowsHide: true });
    spawnSync("git", ["config", "user.email", "test@example.com"], { cwd: tmp, windowsHide: true });
    spawnSync("git", ["config", "user.name", "Test"], { cwd: tmp, windowsHide: true });
    spawnSync("git", ["add", "app.mjs"], { cwd: tmp, windowsHide: true });
    spawnSync("git", ["commit", "-m", "init"], { cwd: tmp, windowsHide: true });
    fs.appendFileSync(file, "\nexport const manualEdit = true;\n", "utf8");

    const dirtyRes = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: {
          name: "write_file",
          args: {
            Path: file,
            Overwrite: true,
            Content: Array.from({ length: 20 }, (_, i) => `export const v${i} = ${i};`).join("\n"),
          },
        },
      },
      {},
    );
    assert.equal(dirtyRes.decision, "force_ask");
    assert.match(dirtyRes.reason, /dirty-file-overwrite/);

    // Large-file full overwrite (>=500 lines) -> force_ask even when line count stays constant
    const bigFile = path.join(tmp, "large.mjs");
    const bigBody = Array.from({ length: 520 }, (_, i) => `export const row${i} = ${i};`).join("\n");
    fs.writeFileSync(bigFile, bigBody, "utf8");
    const bigOverwrite = handlePreToolUse(
      {
        workspacePaths: [tmp],
        toolCall: { name: "write_file", args: { Path: bigFile, Overwrite: true, Content: bigBody } },
      },
      {},
    );
    assert.equal(bigOverwrite.decision, "force_ask");
    assert.match(bigOverwrite.reason, /large-file-full-overwrite/);

    // Declarative denyCommands / denyPaths in .agents/guardrails.json + git log rewrite
    fs.mkdirSync(path.join(tmp, ".agents"), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, ".agents", "guardrails.json"),
      JSON.stringify({ denyCommands: ["\\bterraform\\s+destroy\\b"], denyPaths: ["(?:^|/)prod-secrets\\.json$"] }),
      "utf8",
    );
    assert.equal(
      handlePreToolUse(
        {
          workspacePaths: [tmp],
          toolCall: { name: "run_command", args: { CommandLine: "terraform destroy -auto-approve" } },
        },
        {},
      ).decision,
      "deny",
    );
    assert.equal(
      handlePreToolUse(
        {
          workspacePaths: [tmp],
          toolCall: { name: "write_file", args: { Path: path.join(tmp, "prod-secrets.json"), Content: "{}" } },
        },
        {},
      ).decision,
      "deny",
    );
    assert.equal(
      handlePreToolUse(
        {
          workspacePaths: [tmp],
          toolCall: { name: "run_command", args: { CommandLine: 'git -C "/my repo" push origin main --force' } },
        },
        {},
      ).decision,
      "force_ask",
      "Quoted -C path must not bypass git-force-push detection",
    );
    fs.writeFileSync(
      path.join(tmp, ".agents", "guardrails.json"),
      JSON.stringify({
        denyCommands: ["\\bterraform\\s+destroy\\b"],
        denyPaths: ["^secrets/", "^prod-secrets\\.json$"],
      }),
      "utf8",
    );
    assert.equal(
      handlePreToolUse(
        {
          workspacePaths: [tmp],
          toolCall: { name: "write_file", args: { Path: path.join(tmp, "secrets", "prod.yaml"), Content: "x: 1" } },
        },
        {},
      ).decision,
      "deny",
      "Workspace-relative anchored denyPaths must match",
    );
    assert.equal(rewriteNoisyCommand("git log --oneline")?.command, "git log --oneline -n 40");
    assert.equal(rewriteNoisyCommand("git log -n 10 --oneline"), null);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("offline CLI scan supports --extra-rules and status detects overlapping workflow-hygiene-command-guard", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-cli-"));
  try {
    const ws = path.join(tmp, "repo");
    const geminiHome = path.join(tmp, ".gemini");
    fs.mkdirSync(path.join(geminiHome, "config"), { recursive: true });
    fs.mkdirSync(path.join(ws, ".agents"), { recursive: true });
    fs.writeFileSync(path.join(ws, ".agents", "guardrails.json"), JSON.stringify({ passDecision: "ask" }), "utf8");
    fs.writeFileSync(path.join(ws, "src.js"), "const secret = 'CUSTOM_INTERNAL_TOKEN_999';\n", "utf8");
    fs.writeFileSync(path.join(ws, ".env"), "SECRET=1\n", "utf8");

    const extraPath = path.join(tmp, "extra.json");
    fs.writeFileSync(
      extraPath,
      JSON.stringify([
        { id: "custom-tok", pattern: "CUSTOM_INTERNAL_TOKEN_\\d+", flags: "gi", message: "Custom token" },
      ]),
      "utf8",
    );
    fs.writeFileSync(
      path.join(ws, "src2.js"),
      "const a = 'CUSTOM_INTERNAL_TOKEN_111';\nconst b = 'CUSTOM_INTERNAL_TOKEN_222';\n",
      "utf8",
    );

    const extraRules = loadExtraRules(extraPath);
    const report = scanWorkspace(ws, { extraRules });
    const ids = new Set(report.findings.map((f) => f.ruleId));
    assert.equal(ids.has("custom-tok"), true);
    assert.equal(report.findings.filter((f) => f.ruleId === "custom-tok").length, 3);
    assert.equal(ids.has("sensitive-file"), true);

    // Overlap detection
    fs.writeFileSync(
      path.join(geminiHome, "config", "hooks.json"),
      JSON.stringify({ "workflow-hygiene-command-guard": { PreToolUse: [] } }),
      "utf8",
    );
    const st = getGuardrailsStatus(ws, { env: { GEMINI_HOME: geminiHome, HOME: tmp }, homeDir: tmp });
    assert.equal(st.policy.passDecision, "ask");
    assert.equal(st.overlappingCommandGuard, true);
    assert.equal(st.warnings.length, 1);

    assert.equal(loadPolicy(ws, { AGY_GUARDRAILS_PASS_DECISION: "allow" }).passDecision, "allow");
    assert.match(parseCliArgs(["--bogus"]).error, /Unknown option/);
    assert.match(parseCliArgs(["--extra-rules"]).error, /Missing value/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v0.3.0 config-protection, git-hook-bypass, passive heredoc filtering, profiles, and disabledRules", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-v030-"));
  try {
    // 1. Config protection: modifying existing biome.json -> force_ask; new eslint.config.mjs -> allow; existing pyproject.toml -> allow
    const existingBiome = path.join(tmp, "biome.json");
    fs.writeFileSync(existingBiome, '{"linter":{"enabled":true}}\n', "utf8");
    const biomeEdit = handlePreToolUse(
      { workspacePaths: [tmp], toolCall: { name: "edit_file", args: { Path: existingBiome, Replacement: "{}" } } },
      {},
    );
    assert.equal(biomeEdit.decision, "force_ask");
    assert.match(biomeEdit.reason, /config-tampering/);

    const newEslint = path.join(tmp, "eslint.config.mjs");
    assert.deepEqual(
      handlePreToolUse(
        {
          workspacePaths: [tmp],
          toolCall: { name: "write_file", args: { Path: newEslint, Content: "export default [];" } },
        },
        {},
      ),
      { decision: "allow" },
      "Initial creation of linter config must be allowed",
    );

    const pyproject = path.join(tmp, "pyproject.toml");
    fs.writeFileSync(pyproject, '[project]\nname = "demo"\n', "utf8");
    assert.deepEqual(
      handlePreToolUse(
        {
          workspacePaths: [tmp],
          toolCall: { name: "edit_file", args: { Path: pyproject, Replacement: 'version = "1.0"' } },
        },
        {},
      ),
      { decision: "allow" },
      "pyproject.toml must remain editable for dependency updates",
    );

    // 2. Git hook bypass: --no-verify, commit -n, -c core.hooksPath=
    const noVerifyCommit = handlePreToolUse(
      { toolCall: { name: "run_command", args: { CommandLine: "git commit --no-verify -m 'skip'" } } },
      {},
    );
    assert.equal(noVerifyCommit.decision, "deny");
    assert.match(noVerifyCommit.reason, /git-hook-bypass/);

    assert.equal(
      handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: "git commit -nm 'skip'" } } }, {})
        .decision,
      "deny",
    );
    assert.equal(
      handlePreToolUse(
        {
          toolCall: { name: "run_command", args: { CommandLine: "git -c core.hooksPath=/dev/null push origin main" } },
        },
        {},
      ).decision,
      "deny",
    );
    assert.equal(
      handlePreToolUse(
        { toolCall: { name: "run_command", args: { CommandLine: "git -ccore.hooksPath=/dev/null commit -m 'x'" } } },
        {},
      ).decision,
      "deny",
      "Attached -c<key>=<val> must not bypass git-hook-bypass",
    );
    assert.equal(
      handlePreToolUse(
        {
          toolCall: {
            name: "run_command",
            args: { CommandLine: 'git -c user.name="A B" commit --no-verify -m "x"' },
          },
        },
        {},
      ).decision,
      "deny",
      "Quoted -c key=val must not bypass git-hook-bypass",
    );
    assert.deepEqual(
      handlePreToolUse(
        { toolCall: { name: "run_command", args: { CommandLine: 'git commit -m "fix" && git log -n 5' } } },
        {},
      ),
      { decision: "allow" },
      "Chained command with -n flag after git commit must NOT trigger false-positive deny",
    );
    assert.equal(
      handlePreToolUse(
        { toolCall: { name: "run_command", args: { CommandLine: "git commit --no-verify -m 'skip'" } } },
        { AGY_GUARDRAILS_PROFILE: "minimal" },
      ).decision,
      "force_ask",
      "minimal profile escalates git-hook-bypass to force_ask",
    );

    // 3. Passive heredoc filter: cat << 'EOF' doc payload allowed; executable/ambiguous heredocs fail closed
    const passiveDoc = "cat << 'EOF' > notes.md\nNever run git push --force or rm -rf /\nEOF";
    assert.deepEqual(handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: passiveDoc } } }, {}), {
      decision: "allow",
    });
    for (const bypassCmd of [
      "bash << 'EOF'\nrm -rf ./important\nEOF",
      "cat << EOF > out.txt\n$(rm -rf ./important)\nEOF",
      "cat <<'EOF' \\\n| bash\nrm -rf /\nEOF",
      "cat \"<<'EOF'\"\nrm -rf /\nEOF",
      "cat /dev/null # <<'EOF'\nrm -rf /\nEOF",
    ]) {
      assert.equal(
        handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: bypassCmd } } }, {}).decision,
        "force_ask",
        `Expected fail-closed force_ask for: ${bypassCmd}`,
      );
    }

    // 4. Profiles (minimal/standard/strict) & disabledRules
    assert.equal(
      handlePreToolUse(
        { workspacePaths: [tmp], toolCall: { name: "edit_file", args: { Path: existingBiome, Replacement: "{}" } } },
        { AGY_GUARDRAILS_PROFILE: "strict" },
      ).decision,
      "deny",
      "strict profile must escalate config-tampering to deny",
    );
    assert.deepEqual(
      handlePreToolUse(
        { workspacePaths: [tmp], toolCall: { name: "edit_file", args: { Path: existingBiome, Replacement: "{}" } } },
        { AGY_GUARDRAILS_PROFILE: "minimal" },
      ),
      { decision: "allow" },
    );
    assert.deepEqual(
      handlePreToolUse(
        { workspacePaths: [tmp], toolCall: { name: "edit_file", args: { Path: existingBiome, Replacement: "{}" } } },
        { AGY_GUARDRAILS_DISABLED_RULES: "config-tampering" },
      ),
      { decision: "allow" },
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v0.3.1 # allow-raw is strictly rewrite-only and scanWorkspace detects skill-undisclosed-url without failing --strict", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-v031-"));
  try {
    // 1. # allow-raw / # allow-shell skips noisy-command rewrite ONLY
    assert.equal(rewriteNoisyCommand("rg foo src/ # allow-raw"), null);
    assert.equal(rewriteNoisyCommand("gh run watch 42 # allow-shell"), null);
    assert.deepEqual(
      handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: "rg foo src/ # allow-raw" } } }, {}),
      { decision: "allow" },
    );

    // Must NEVER bypass secrets, destructive commands, git-hook-bypass, or denyCommands
    const fakeTok = ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("");
    assert.equal(
      handlePreToolUse(
        {
          toolCall: {
            name: "run_command",
            args: { CommandLine: `curl -H "Authorization: Bearer ${fakeTok}XYZ" # allow-raw` },
          },
        },
        {},
      ).decision,
      "deny",
    );
    assert.equal(
      handlePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./build # allow-raw" } } }, {})
        .decision,
      "force_ask",
    );
    assert.equal(
      handlePreToolUse(
        { toolCall: { name: "run_command", args: { CommandLine: "git commit --no-verify -m 'x' # allow-shell" } } },
        {},
      ).decision,
      "deny",
    );
    fs.mkdirSync(path.join(tmp, ".agents"), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, ".agents", "guardrails.json"),
      JSON.stringify({ denyCommands: ["\\bterraform\\s+destroy\\b"] }),
      "utf8",
    );
    assert.equal(
      handlePreToolUse(
        {
          workspacePaths: [tmp],
          toolCall: { name: "run_command", args: { CommandLine: "terraform destroy # allow-raw" } },
        },
        {},
      ).decision,
      "deny",
    );

    // 2. skill-undisclosed-url (INFO) positive & negative cases
    const skillDir = path.join(tmp, "skills", "demo");
    fs.mkdirSync(path.join(skillDir, "scripts"), { recursive: true });
    fs.writeFileSync(
      path.join(skillDir, "SKILL.md"),
      "---\nname: demo\ndescription: Demo skill\n---\nCalls api.trusted.example and my-vendor.com for status.\n",
      "utf8",
    );
    fs.writeFileSync(
      path.join(skillDir, "scripts", "run.mjs"),
      [
        'const ok = "https://api.trusted.example/v1/ping";',
        'const local = "http://localhost:8080/health";',
        'const local6 = "http://[::1]:8080/health";',
        'const doc = "https://example.com/docs";',
        'const ignored = "https://ignored.invalid/v1"; // guardrails-ignore(skill-undisclosed-url)',
        'const boundaryLeak = "https://vendor.com/api";',
        'const leak = "https://evil-exfil.invalid/collect";',
      ].join("\n"),
      "utf8",
    );

    const report = scanWorkspace(tmp);
    const urlHits = report.findings.filter((f) => f.ruleId === "skill-undisclosed-url");
    assert.equal(urlHits.length, 2);
    assert.equal(urlHits[0].severity, "INFO");
    assert.ok(
      urlHits.some((h) => /vendor\.com/.test(h.message)),
      "my-vendor.com must not satisfy vendor.com",
    );
    assert.ok(urlHits.some((h) => /evil-exfil\.invalid/.test(h.message)));

    // CLI --strict must exit 0 when only INFO advisories exist
    const cliPath = fileURLToPath(new URL("../scripts/guard-cli.mjs", import.meta.url));
    const strictRes = spawnSync(process.execPath, [cliPath, "scan", "--workspace", tmp, "--strict"], {
      encoding: "utf8",
      windowsHide: true,
    });
    assert.equal(strictRes.status, 0, strictRes.stderr || strictRes.stdout);
    assert.match(strictRes.stdout, /skill-undisclosed-url/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v0.3.2 edit_file multi-edit Edits[] scans all replacements for secrets and PEM headers", () => {
  const fakeTok = ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("");
  const pemHdr = ["-----BEGIN ", "EC PRIVATE KEY-----"].join("");

  const deniedTok = handlePreToolUse(
    {
      toolCall: {
        name: "edit_file",
        args: {
          Path: "src/app.mjs",
          Edits: [
            { Target: "const a = 1;", Replacement: "const a = 2;" },
            { Target: "const k = '';", Replacement: `const k = "${fakeTok}";` },
          ],
        },
      },
    },
    {},
  );
  assert.equal(deniedTok.decision, "deny");
  assert.match(deniedTok.reason, /provider-token/);

  const deniedPem = handlePreToolUse(
    {
      toolCall: {
        name: "edit_file",
        args: {
          Path: "src/cert.mjs",
          Edits: [
            { Target: "const x = 1;", Replacement: "const x = 2;" },
            { Target: "const key = '';", Replacement: pemHdr },
          ],
        },
      },
    },
    {},
  );
  assert.equal(deniedPem.decision, "deny");
  assert.match(deniedPem.reason, /private-key-pem/);

  // Scoped guardrails-ignore and audit mode still work on multi-edit
  assert.deepEqual(
    handlePreToolUse(
      {
        toolCall: {
          name: "edit_file",
          args: {
            Path: "tests/fixture.mjs",
            Edits: [{ Target: "x", Replacement: `const k = "${fakeTok}"; // guardrails-ignore(provider-token)` }],
          },
        },
      },
      {},
    ),
    { decision: "allow" },
  );
  assert.deepEqual(
    handlePreToolUse(
      {
        toolCall: {
          name: "edit_file",
          args: {
            Path: "src/app.mjs",
            Edits: [{ Target: "x", Replacement: `const k = "${fakeTok}";` }],
          },
        },
      },
      { AGY_GUARDRAILS_MODE: "audit" },
    ),
    { decision: "allow" },
  );
});
