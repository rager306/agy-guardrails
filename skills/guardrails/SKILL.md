---
name: guardrails
description: Offline workspace security scanner and active PreToolUse policy inspector for AGY Guardrails. Use when asked to scan a workspace for leaked secrets/private keys/sensitive files, check active PreToolUse guardrails status, or configure `.agents/guardrails.json`.
compatibility: Zero-dependency Node.js >= 20 ESM. Works on Ubuntu CLI, Windows Antigravity IDE/App, and WSL.
---

# AGY Guardrails (`/guardrails`)

Run an offline scan for accidental secret/PEM leaks and sensitive files, or inspect the active `PreToolUse` guardrail policy for this workspace.

## Locate `<plugin-root>`
- Linux / Ubuntu WSL: `~/.gemini/config/plugins/agy-guardrails`
- Windows PowerShell: `%USERPROFILE%\.gemini\config\plugins\agy-guardrails`
- Workspace-local install: `.agents/plugins/agy-guardrails`

## Commands

### 1. Scan Workspace for Secrets & Sensitive Files
```bash
node <plugin-root>/scripts/guard-cli.mjs scan --workspace .
```

Optional flags:
- `--json`: emit machine-readable JSON findings.
- `--strict`: exit `1` when any blocking finding (`HIGH`, `MEDIUM`, or `WARN`) is reported (`INFO` advisories such as `skill-undisclosed-url` are printed without failing strict mode).
- `--extra-rules <path.json>`: load additional declarative regex rules (`[{ "id", "pattern", "flags", "severity", "message" }]`).

### 2. Inspect Active Policy & Hook Overlap
```bash
node <plugin-root>/scripts/guard-cli.mjs status --workspace . --json
```

### 3. Inspect Runtime Telemetry & Audit Ring (`stats`)
```bash
node <plugin-root>/scripts/guard-cli.mjs stats --days 7 --json
```

Optional flags: `--audit-file <path>`, `--days <N>`, `--limit <N>`, `--json`. Reads bounded, secret-redacted `audit.jsonl` and `last-seen.json` across CLI/App/IDE `plugin_data/agy-guardrails` folders.

## Runtime `PreToolUse` Protections (Automatic While Plugin Is Enabled)
1. **Secret & PEM Leak Gate (`decision: "deny"`):** blocks writing PEM headers, provider tokens (`ghp_`, `github_pat_`, `sk-`, `AIza`, `AKIA`, `Bearer`) across `write_file`, single and multi-edit `edit_file({ Edits })` (`agy >= 1.5.22`), `replace_file_content`, `multi_replace_file_content`, or running commands with literal tokens. Synthetic test-only lines may opt out via `// guardrails-ignore(<rule-id>)`.
2. **Sensitive File Escalation (`decision: "force_ask"`):** prompts before writing `.env` (excluding `.env.example`/`.sample`/`.template`), `id_rsa`/`id_ed25519`, or `.pem`/`.key` files.
3. **Destructive Command Escalation (`decision: "force_ask"`):** prompts before `rm -rf`, `git push --force`, `git reset --hard`, `git clean -f`, `DROP TABLE`, `TRUNCATE TABLE`, or `Remove-Item -Recurse -Force`.
4. **Dirty-File & Large-Shrink Anti-Clobber (`decision: "force_ask"`):** prompts when full overwrite targets a git-dirty file or shrinks an existing file by `> 50%`.
5. **Conservative Noisy-Command Output Bounding (`decision: "allow"` + `overwrite`):** adds `--compact`, `-L error`, `--max-count 20 --max-columns 240 --max-columns-preview` (for `rg`, preventing multi-file and minified-line spills), `-m 80`, `-n 40`, or `-q` on simple non-chained commands. Append `# allow-raw` (or `# allow-shell`) to bypass noisy-command rewriting for a single command; this marker is strictly rewrite-only and never bypasses secret, destructive, `git-hook-bypass`, `stage-locked-path`, or `denyCommands` checks.
6. **Opt-in Holdout Stage Write-Lock (`.agents/.stage`):** when `.agents/.stage` exists (`{ "stage": "green", "lockedPaths": ["^tests/"] }` or plain stage name + `stageLockedPaths` in `.agents/guardrails.json`), writes/edits to locked holdout paths are denied (`stage-locked-path`) to prevent weakening holdout tests during GREEN implementation waves (`0 ms` when `.agents/.stage` is absent).
7. **Opt-in `gemini-decision-2` Gray-Zone Verifier:** Disabled by default (`0 ms` / `$0`). Opt in via `AGY_GUARDRAILS_DECISION_GATE=on` or `guardrailsGrayZone.enabled: true` in `~/.gemini/config/decision.json` (API key read from `env[apiKeyEnv]` with optional user-global `"apiKeyEnvFile"` fallback; literal `apiKey` ignored). Runs only on ambiguous `force_ask` hits (never weakens hard `deny` rules or `sensitive-file` prompts), escalates malicious/prompt-injected actions to `deny`, optionally downgrades verified benign localized build cleanups to `allow`, and fails closed to `force_ask` on error or timeout.
8. **Offline Skill Script URL Audit (`skill-undisclosed-url`, `INFO`):** `guard-cli.mjs scan` flags external hostnames in `skills/<name>/scripts/*` that are not disclosed in the sibling `SKILL.md` (opt out per line via `// guardrails-ignore(skill-undisclosed-url)`).

## Platform Boundaries (Not an OS Sandbox)
- `agy-guardrails` is a best-effort `PreToolUse` safety net, not an OS or container sandbox; enforce hard security boundaries with OS permissions, containers, and git/CI controls.
- Under Antigravity `request-review` mode, `PreToolUse` `overwrite` mutations may be ignored by the host (`#575`).
- Under Antigravity Auto mode, returning `{"decision":"allow"}` does not disable host auto-review prompts when the host itself requests confirmation (`#2338`).
- On `agy >= 1.5.28`, `force_ask` enforces strict one-time confirmation without an "always allow" bypass.
- `invoke_subagent` calls can bypass `PreToolUse` `deny` enforcement in affected Antigravity releases (`#640`), and native `/swarm` workers skip installed plugin `hooks.json` (`#2739`; use standalone `~/.gemini/config/hooks.json` or `.agents/hooks.json` when `/swarm` PreToolUse enforcement is needed).
- Non-admin hooks fail open on crash or `5s` timeout (`#2758`); `agy-guardrails` always exits `0` with an explicit JSON `decision`.
- Antigravity IDE/ACP surfaces do not guarantee full `PreToolUse` hook parity with CLI; run offline `/guardrails scan` before commits when working from IDE/App surfaces.

## Configuration (`.agents/guardrails.json` or Env)
- `AGY_GUARDRAILS_MODE`: `enforce` (default) | `audit` (recommended low-friction mode: passes through with explicit `{"decision":"allow"}` and no command rewrites while keeping `/guardrails scan` active) | `off`
- `AGY_GUARDRAILS_PASS_DECISION`: `allow` (default) | `ask`
- `AGY_GUARDRAILS_REWRITE`: `1` (default) | `0`
- `AGY_GUARDRAILS_CLOBBER`: `1` (default) | `0` (`AGY_GUARDRAILS_CLOBBER_RATIO`, default `0.5`)
- `AGY_GUARDRAILS_SECRETS` / `AGY_GUARDRAILS_SENSITIVE_FILES` / `AGY_GUARDRAILS_DESTRUCTIVE`: `1` (default) | `0`
- `AGY_GUARDRAILS_AUDIT_LOG`: custom path for `audit.jsonl`, or `0` to disable ring telemetry (defaults to `PLUGIN_DATA/audit.jsonl` when `PLUGIN_DATA` is set)
- `AGY_GUARDRAILS_DECISION_GATE`: `off` (default) | `on` (or set `guardrailsGrayZone.enabled: true` in `~/.gemini/config/decision.json`; never stores literal `apiKey`, reads from `GEMINI_API_KEY` / `apiKeyEnv` with optional user-global `"apiKeyEnvFile"` fallback)
