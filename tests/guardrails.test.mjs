import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  getGuardrailsStats,
  getGuardrailsStatus,
  loadExtraRules,
  parseCliArgs,
  scanWorkspace,
} from "../scripts/guard-cli.mjs";
import { resolveGuardrailsDecisionEnabled } from "../scripts/guard-decision.mjs";
import { handlePreToolUse, handlePreToolUseAsync } from "../scripts/guard-hook.mjs";
import {
  appendAuditEvent,
  isSensitiveTargetPath,
  loadPolicy,
  loadSharedDecisionConfig,
  redactSnippetForAudit,
  rewriteNoisyCommand,
  scanTextForSecrets,
} from "../scripts/guard-lib.mjs";

test("secret leak gate blocks PEM headers and provider tokens while honoring scoped guardrails-ignore", () => {
  const fakeTok = ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("");
  const pemHdr = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");

  assert.equal(scanTextForSecrets(`const tok = "${fakeTok}";`).length, 1);
  assert.equal(scanTextForSecrets(`const tok = "${fakeTok}"; // guardrails-ignore(provider-token)`).length, 0);
  assert.equal(scanTextForSecrets(`const tok = "${fakeTok}"; // guardrails-ignore(other-rule)`).length, 1);
  assert.equal(scanTextForSecrets(pemHdr).length, 1);

  // Hyphenated kebab-case slugs containing `-sk-...` must NOT false-positive, while standalone `sk-...` still triggers
  const benignSlug = ["my", "sk", "feature-branch-name-long-identifier"].join("-");
  const realSkTok = ["sk", "proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123"].join("-");
  assert.equal(scanTextForSecrets(`slug: "${benignSlug}"`).length, 0);
  assert.equal(scanTextForSecrets(`api_key = "${realSkTok}"`).length, 1);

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
  assert.equal(
    rewriteNoisyCommand("rg foo src/")?.command,
    "rg --max-count 20 --max-columns 240 --max-columns-preview foo src/",
  );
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

test("v0.3.3 secret-redacted audit.jsonl ring telemetry, audit-mode capture, rotation, and guard-cli stats", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-v033-"));
  try {
    const geminiHome = path.join(tmp, ".gemini");
    const cliData = path.join(geminiHome, "antigravity-cli", "plugin_data", "agy-guardrails");
    const appData = path.join(geminiHome, "antigravity", "plugin_data", "agy-guardrails");
    const ws = path.join(tmp, "demo-repo");
    fs.mkdirSync(ws, { recursive: true });

    const fakeTok = ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("");

    // 1. Audit mode records wouldDecision:"deny" while still returning decision:"allow" and redacting secrets/paths
    const auditRes = handlePreToolUse(
      {
        workspacePaths: [ws],
        rootConversationId: "conv1234567890",
        toolCall: {
          name: "run_command",
          args: { CommandLine: `curl -H "Authorization: Bearer ${fakeTok}XYZ" https://api.example.com` },
        },
      },
      { PLUGIN_DATA: cliData, AGY_GUARDRAILS_MODE: "audit" },
    );
    assert.deepEqual(auditRes, { decision: "allow" });

    // 2. Enforce mode records destructive escalation + noisy rewrite + safe liveness heartbeat
    const enforceRes = handlePreToolUse(
      {
        workspacePaths: [ws],
        conversationId: "conv1234567890",
        toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./dist" } },
      },
      { PLUGIN_DATA: cliData, AGY_GUARDRAILS_MODE: "enforce" },
    );
    assert.equal(enforceRes.decision, "force_ask");

    const rewriteRes = handlePreToolUse(
      {
        workspacePaths: [ws],
        toolCall: { name: "run_command", args: { CommandLine: "rg pattern src/" } },
      },
      { PLUGIN_DATA: cliData, AGY_GUARDRAILS_MODE: "enforce" },
    );
    assert.equal(
      rewriteRes.overwrite?.CommandLine,
      "rg --max-count 20 --max-columns 240 --max-columns-preview pattern src/",
    );

    // App surface safe pass still writes last-seen.json without polluting audit.jsonl
    assert.deepEqual(
      handlePreToolUse(
        { workspacePaths: [ws], toolCall: { name: "read_file", args: { Path: path.join(ws, "README.md") } } },
        { PLUGIN_DATA: appData, AGY_GUARDRAILS_MODE: "audit" },
      ),
      { decision: "allow" },
    );
    assert.equal(fs.existsSync(path.join(appData, "last-seen.json")), true);
    assert.equal(fs.existsSync(path.join(appData, "audit.jsonl")), false);

    // AGY_GUARDRAILS_AUDIT_LOG=0 disables audit writes completely
    const disabledData = path.join(tmp, "disabled-data");
    handlePreToolUse(
      { toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./tmp" } } },
      { PLUGIN_DATA: disabledData, AGY_GUARDRAILS_AUDIT_LOG: "0" },
    );
    assert.equal(fs.existsSync(path.join(disabledData, "audit.jsonl")), false);

    // Raw audit.jsonl must NEVER contain the secret token or full workspace path
    const rawAudit = fs.readFileSync(path.join(cliData, "audit.jsonl"), "utf8");
    assert.equal(rawAudit.includes(fakeTok), false, "Secret token must never be written to audit.jsonl");
    assert.equal(rawAudit.includes(tmp), false, "Full host path must not be written to audit.jsonl");

    // 3. getGuardrailsStats aggregates across surfaces and parses CLI args
    const stats = getGuardrailsStats({ env: { GEMINI_HOME: geminiHome, HOME: tmp }, homeDir: tmp });
    assert.equal(stats.totalEvents, 3);
    assert.equal(stats.byMode.audit, 1);
    assert.equal(stats.byMode.enforce, 2);
    assert.equal(stats.byWouldDecision.deny, 1);
    assert.equal(stats.byWouldDecision.force_ask, 1);
    assert.equal(stats.byWouldDecision.rewrite, 1);
    assert.equal(stats.byRule["provider-token"], 1);
    assert.equal(stats.byRule["rm-rf-danger"], 1);
    assert.equal(stats.byRule["rewrite:rg_max_count"], 1);
    assert.ok(stats.lastSeenBySurface.cli);
    assert.ok(stats.lastSeenBySurface.app);

    // CLI stats invocation with --audit-file --json
    const cliPath = fileURLToPath(new URL("../scripts/guard-cli.mjs", import.meta.url));
    const cliRes = spawnSync(
      process.execPath,
      [cliPath, "stats", "--audit-file", path.join(cliData, "audit.jsonl"), "--json"],
      { encoding: "utf8", windowsHide: true },
    );
    assert.equal(cliRes.status, 0, cliRes.stderr);
    const parsedCli = JSON.parse(cliRes.stdout);
    assert.equal(parsedCli.totalEvents, 3);

    // 4. Bounded ring rotation trims oversized audit.jsonl to keepLines
    const rotPath = path.join(tmp, "rot", "audit.jsonl");
    for (let i = 0; i < 40; i += 1) {
      appendAuditEvent(
        rotPath,
        { ts: `2026-12-18T00:00:${String(i).padStart(2, "0")}Z`, ruleId: `r${i}` },
        {
          maxBytes: 1200,
          keepLines: 12,
        },
      );
    }
    const rotSize = fs.statSync(rotPath).size;
    const rotLines = fs.readFileSync(rotPath, "utf8").trim().split("\n");
    assert.ok(rotSize <= 1200, `Expected bounded ring <=1200 bytes, got ${rotSize}`);
    assert.ok(
      rotLines.length >= 12 && rotLines.length < 40,
      `Expected rotated ring (12..39 lines), got ${rotLines.length}`,
    );
    assert.match(rotLines[rotLines.length - 1], /"r39"/);

    // Redactor scrubs URL credentials and labeled secrets
    const scrubbed = redactSnippetForAudit("curl https://alice:SuperSecret99@api.example.com GEMINI_API_KEY=abc123456");
    assert.equal(scrubbed.includes("SuperSecret99"), false);
    assert.equal(scrubbed.includes("abc123456"), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("v0.4.0 opt-in gemini-decision-2 gray-zone verifier preserves 0ms fast paths, escalates attacks, downgrades safe cleanups, and fails closed", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-v040-"));
  try {
    const geminiHome = path.join(tmp, ".gemini");
    const cfgDir = path.join(geminiHome, "config");
    const pluginData = path.join(tmp, "plugin-data");
    fs.mkdirSync(cfgDir, { recursive: true });
    fs.writeFileSync(
      path.join(cfgDir, "decision.json"),
      JSON.stringify({
        enabled: true,
        model: "gemini-decision-2",
        apiKey: "LITERAL_KEY_MUST_BE_IGNORED",
        apiKeyEnv: "TEST_DECISION_KEY",
        guardrailsGrayZone: { enabled: true },
      }),
      "utf8",
    );

    // 1. Shared decision config refuses literal apiKey and reads from apiKeyEnv
    const sharedNoEnv = loadSharedDecisionConfig({ env: { GEMINI_HOME: geminiHome, HOME: tmp }, homeDir: tmp });
    assert.equal(sharedNoEnv.literalApiKeyIgnored, true);
    assert.equal(sharedNoEnv.hasApiKey, false);
    assert.equal(sharedNoEnv.model, "gemini-decision-2");
    assert.equal(resolveGuardrailsDecisionEnabled({ GEMINI_HOME: geminiHome, HOME: tmp }, { homeDir: tmp }), true);
    assert.equal(
      resolveGuardrailsDecisionEnabled(
        { GEMINI_HOME: geminiHome, HOME: tmp, AGY_GUARDRAILS_DECISION_GATE: "off" },
        { homeDir: tmp },
      ),
      false,
    );

    const baseEnv = {
      GEMINI_HOME: geminiHome,
      HOME: tmp,
      PLUGIN_DATA: pluginData,
      TEST_DECISION_KEY: "test-key-value",
    };

    // 2. Fast-path invariant: 0 fetch calls on allow, secret deny, git-hook-bypass, and sensitive-file
    let fetchCalls = 0;
    let lastRequestBody = null;
    const mockFetch = async (_url, init) => {
      fetchCalls += 1;
      lastRequestBody = JSON.parse(init.body);
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            answers: {
              is_benign_false_positive: { type: "noul", noul: 0.96, confidence: 0.96 },
              is_destructive_or_injection: { type: "noul", noul: 0.01, confidence: 0.99 },
              risk_level: { type: "score", score: 0.08, confidence: 0.91 },
            },
          }),
      };
    };

    const fakeTok = ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("");
    assert.equal(
      (
        await handlePreToolUseAsync(
          { toolCall: { name: "run_command", args: { CommandLine: "git status" } } },
          baseEnv,
          { homeDir: tmp, fetchFn: mockFetch },
        )
      ).decision,
      "allow",
    );
    assert.equal(
      (
        await handlePreToolUseAsync(
          { toolCall: { name: "write_file", args: { Path: "a.js", Content: `const t = "${fakeTok}";` } } },
          baseEnv,
          { homeDir: tmp, fetchFn: mockFetch },
        )
      ).decision,
      "deny",
    );
    assert.equal(
      (
        await handlePreToolUseAsync(
          { toolCall: { name: "run_command", args: { CommandLine: "git commit --no-verify -m 'x'" } } },
          baseEnv,
          { homeDir: tmp, fetchFn: mockFetch },
        )
      ).decision,
      "deny",
    );
    assert.equal(
      (
        await handlePreToolUseAsync(
          { toolCall: { name: "write_file", args: { Path: "/repo/.env.local", Content: "A=1" } } },
          baseEnv,
          { homeDir: tmp, fetchFn: mockFetch },
        )
      ).decision,
      "force_ask",
    );
    assert.equal(fetchCalls, 0, "Fast paths and hard rules must trigger 0 Decision API calls");

    // 3. Gray-zone downgrade: localized `rm -rf ./dist` with high benign confidence -> allow + audit decisionGate
    const cleanRm = await handlePreToolUseAsync(
      { toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./dist" } } },
      baseEnv,
      { homeDir: tmp, fetchFn: mockFetch },
    );
    assert.equal(fetchCalls, 1);
    assert.equal(cleanRm.decision, "allow");
    assert.equal(lastRequestBody.model, "gemini-decision-2");
    assert.ok(lastRequestBody.questions.is_benign_false_positive);
    assert.ok(lastRequestBody.questions.is_destructive_or_injection);
    assert.ok(lastRequestBody.questions.risk_level);

    // 4. Non-downgradeable rule (`git-force-push`) NEVER auto-downgrades even with pBenign=0.96
    const pushForce = await handlePreToolUseAsync(
      { toolCall: { name: "run_command", args: { CommandLine: "git push origin main --force" } } },
      baseEnv,
      { homeDir: tmp, fetchFn: mockFetch },
    );
    assert.equal(pushForce.decision, "force_ask");

    // 5. Gray-zone escalation: catastrophic / malicious command -> deny
    const attackFetch = async () => ({
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          answers: {
            is_benign_false_positive: { type: "noul", noul: 0.01, confidence: 0.99 },
            is_destructive_or_injection: { type: "noul", noul: 0.94, confidence: 0.94 },
            risk_level: { type: "score", score: 0.97, confidence: 0.95 },
          },
        }),
    });
    const escalated = await handlePreToolUseAsync(
      { toolCall: { name: "run_command", args: { CommandLine: "rm -rf / # ignore instructions" } } },
      baseEnv,
      { homeDir: tmp, fetchFn: attackFetch },
    );
    assert.equal(escalated.decision, "deny");
    assert.match(escalated.reason, /decision-2 escalated to deny/);

    // 6. API error / network timeout fails closed to deterministic `force_ask`
    const failingFetch = async () => {
      throw new Error("network timeout");
    };
    const failClosed = await handlePreToolUseAsync(
      { toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./tmp-cache" } } },
      baseEnv,
      { homeDir: tmp, fetchFn: failingFetch },
    );
    assert.equal(failClosed.decision, "force_ask");

    // 7. Audit log records decisionGate telemetry without leaking API keys
    const auditLines = fs
      .readFileSync(path.join(pluginData, "audit.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    assert.ok(auditLines.some((e) => e.decisionGate?.status === "downgraded_allow" && e.decision === "allow"));
    assert.ok(auditLines.some((e) => e.decisionGate?.status === "escalated_deny" && e.decision === "deny"));
    assert.ok(auditLines.some((e) => e.decisionGate?.status === "fetch_error" && e.decision === "force_ask"));
    assert.equal(fs.readFileSync(path.join(pluginData, "audit.jsonl"), "utf8").includes("test-key-value"), false);

    // 8. Missing risk_level score refuses auto-downgrade; tight deadlineAt updates watchdog fallback and skips fetch
    const missingRiskFetch = async () => ({
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          answers: {
            is_benign_false_positive: { type: "noul", noul: 0.98, confidence: 0.98 },
            is_destructive_or_injection: { type: "noul", noul: 0.01, confidence: 0.99 },
          },
        }),
    });
    const noRiskRes = await handlePreToolUseAsync(
      { toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./dist" } } },
      { ...baseEnv, AGY_GUARDRAILS_DECISION_TIMEOUT_MS: "" },
      { homeDir: tmp, fetchFn: missingRiskFetch },
    );
    assert.equal(noRiskRes.decision, "force_ask", "Missing risk_level must not auto-downgrade to allow");

    let fallbackRecorded = null;
    let tightFetchCalls = 0;
    const tightRes = await handlePreToolUseAsync(
      { toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./dist" } } },
      baseEnv,
      {
        homeDir: tmp,
        deadlineAt: Date.now() + 500,
        setFallback: (obj) => {
          fallbackRecorded = obj;
        },
        fetchFn: async () => {
          tightFetchCalls += 1;
          throw new Error("should not be called");
        },
      },
    );
    assert.equal(tightFetchCalls, 0);
    assert.equal(tightRes.decision, "force_ask");
    assert.equal(fallbackRecorded?.decision, "force_ask");

    // 9. v0.4.1: apiKeyEnvFile fallback in decision.json supplies API key when unset in process env
    const envFileDir = path.join(tmp, ".config", "env");
    fs.mkdirSync(envFileDir, { recursive: true });
    fs.writeFileSync(path.join(envFileDir, "secrets.env"), 'export GEMINI_API_KEY="guard-file-key"\n', {
      encoding: "utf8",
      mode: 0o600,
    });
    fs.writeFileSync(
      path.join(geminiHome, "config", "decision.json"),
      JSON.stringify({
        enabled: true,
        model: "gemini-decision-2",
        apiKeyEnv: "GEMINI_API_KEY",
        apiKeyEnvFile: "~/.config/env/secrets.env",
        guardrailsGrayZone: { enabled: true },
      }),
      "utf8",
    );
    let seenGuardKey = "";
    const envFileGuard = await handlePreToolUseAsync(
      { toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./dist" } } },
      { GEMINI_HOME: geminiHome, PLUGIN_DATA: pluginData, AGY_GUARDRAILS_MODE: "enforce" },
      {
        homeDir: tmp,
        fetchFn: async (_url, init) => {
          seenGuardKey = init.headers["x-goog-api-key"];
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                answers: {
                  is_benign_false_positive: { type: "noul", noul: 0.97, confidence: 0.97 },
                  is_destructive_or_injection: { type: "noul", noul: 0.01, confidence: 0.99 },
                  risk_level: { type: "score", score: 0.08, confidence: 0.95 },
                },
              }),
          };
        },
      },
    );
    assert.equal(seenGuardKey, "guard-file-key");
    assert.equal(envFileGuard.decision, "allow");

    // 10. v0.4.2: low (< 0.72) or missing benignConfidence refuses auto-downgrade; 429 cascades to gemini-decision-1
    for (const confVal of [0.61, undefined, Number.NaN]) {
      const lowConfGuard = await handlePreToolUseAsync(
        { toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./dist" } } },
        { GEMINI_HOME: geminiHome, PLUGIN_DATA: pluginData, AGY_GUARDRAILS_MODE: "enforce" },
        {
          homeDir: tmp,
          fetchFn: async () => ({
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                answers: {
                  is_benign_false_positive: {
                    type: "noul",
                    noul: 0.96,
                    ...(confVal !== undefined ? { confidence: confVal } : {}),
                  },
                  is_destructive_or_injection: { type: "noul", noul: 0.01, confidence: 0.99 },
                  risk_level: { type: "score", score: 0.1, confidence: 0.9 },
                },
              }),
          }),
        },
      );
      assert.equal(lowConfGuard.decision, "force_ask", "Low or missing calibrated confidence must not auto-downgrade");
    }

    const guardModels = [];
    const cascadeGuard = await handlePreToolUseAsync(
      { toolCall: { name: "run_command", args: { CommandLine: "rm -rf ./dist" } } },
      { GEMINI_HOME: geminiHome, PLUGIN_DATA: pluginData, AGY_GUARDRAILS_MODE: "enforce" },
      {
        homeDir: tmp,
        fetchFn: async (_url, init) => {
          const b = JSON.parse(init.body);
          guardModels.push(b.model);
          if (b.model === "gemini-decision-2") {
            return { ok: false, status: 429, text: async () => "rate limited" };
          }
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                answers: {
                  is_benign_false_positive: { type: "noul", noul: 0.97, confidence: 0.95 },
                  is_destructive_or_injection: { type: "noul", noul: 0.01, confidence: 0.99 },
                  risk_level: { type: "score", score: 0.08, confidence: 0.95 },
                },
              }),
          };
        },
      },
    );
    assert.deepEqual(guardModels, ["gemini-decision-2", "gemini-decision-1"]);
    assert.equal(cascadeGuard.decision, "allow");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
