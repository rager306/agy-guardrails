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
- `--strict`: exit `1` when any finding is reported.
- `--extra-rules <path.json>`: load additional declarative regex rules (`[{ "id", "pattern", "flags", "severity", "message" }]`).

### 2. Inspect Active Policy & Hook Overlap
```bash
node <plugin-root>/scripts/guard-cli.mjs status --workspace . --json
```

## Runtime `PreToolUse` Protections (Automatic While Plugin Is Enabled)
1. **Secret & PEM Leak Gate (`decision: "deny"`):** blocks writing PEM headers, provider tokens (`ghp_`, `github_pat_`, `sk-`, `AIza`, `AKIA`, `Bearer`), or running commands with literal tokens. Synthetic test-only lines may opt out via `// guardrails-ignore(<rule-id>)`.
2. **Sensitive File Escalation (`decision: "force_ask"`):** prompts before writing `.env` (excluding `.env.example`/`.sample`/`.template`), `id_rsa`/`id_ed25519`, or `.pem`/`.key` files.
3. **Destructive Command Escalation (`decision: "force_ask"`):** prompts before `rm -rf`, `git push --force`, `git reset --hard`, `git clean -f`, `DROP TABLE`, `TRUNCATE TABLE`, or `Remove-Item -Recurse -Force`.
4. **Dirty-File & Large-Shrink Anti-Clobber (`decision: "force_ask"`):** prompts when full overwrite targets a git-dirty file or shrinks an existing file by `> 50%`.
5. **Conservative Noisy-Command Output Bounding (`decision: "allow"` + `overwrite`):** adds `--compact`, `-L error`, `--max-count 80`, `-m 80`, or `-q` on simple non-chained commands.

## Configuration (`.agents/guardrails.json` or Env)
- `AGY_GUARDRAILS_MODE`: `enforce` (default) | `audit` | `off`
- `AGY_GUARDRAILS_PASS_DECISION`: `allow` (default) | `ask`
- `AGY_GUARDRAILS_REWRITE`: `1` (default) | `0`
- `AGY_GUARDRAILS_CLOBBER`: `1` (default) | `0` (`AGY_GUARDRAILS_CLOBBER_RATIO`, default `0.5`)
- `AGY_GUARDRAILS_SECRETS` / `AGY_GUARDRAILS_SENSITIVE_FILES` / `AGY_GUARDRAILS_DESTRUCTIVE`: `1` (default) | `0`
