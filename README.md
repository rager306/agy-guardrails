# AGY Guardrails (`agy-guardrails`)

Zero-dependency, zero-MCP `PreToolUse` safety net and offline secret scanner for **Google Antigravity** (Ubuntu CLI `agy`, Windows IDE/App, and Windows + Ubuntu WSL).

Pure Node.js ESM (`>= 20`), zero custom `agents/*.md` (1× standard quota), zero `always_on` rules, and explicit `{"decision":"allow"}` fail-open protocol compliance.

## Install & Update

```bash
agy plugin install https://github.com/rager306/agy-guardrails
```

## What It Protects

1. **Secret & PEM Leak Blocker (`decision: "deny"`):** Blocks writes, single and multi-edit `edit_file({ Edits })` (`agy >= 1.5.22`), and shell commands containing PEM private key headers, cloud/provider tokens (`ghp_`, `github_pat_`, `sk-`, `AIza`, `AKIA`, `Bearer`), with scoped `guardrails-ignore(<rule-id>)` support for synthetic test fixtures, plus declarative `denyCommands` / `denyPaths` in `.agents/guardrails.json`.
2. **Sensitive File Escalation (`decision: "force_ask"`):** Prompts before writing `.env` (exempting `.env.example`/`.sample`/`.template`), SSH private keys, or `.pem`/`.key` files (strict one-time prompt on `agy >= 1.5.28`).
3. **Destructive Command Escalation (`decision: "force_ask"`):** Prompts before `rm -rf`, `git push --force`, `git reset --hard`, `git clean -f`, `DROP TABLE`, `TRUNCATE TABLE`, or `Remove-Item -Recurse -Force`.
4. **Dirty-File, Large-Shrink & Full-Rewrite Anti-Clobber (`decision: "force_ask"`):** Prompts when a full file overwrite targets a file with uncommitted git edits, shrinks an existing file by `> 50%`, or rewrites an existing `>= 500`-line file wholesale (steering toward targeted `edit_file` diffs).
5. **Conservative Noisy-Command Output Bounding (`decision: "allow"` + `overwrite`):** Adds `--compact`, `-L error`, `--max-count 80`, `-m 80`, `-n 40`, or `-q` on simple non-chained commands (`gh run watch`, `cargo deny`, `rg`, `git grep`, `grep`, `git log`, `docker compose pull`).
6. **Offline `/guardrails` CLI (`scripts/guard-cli.mjs`):** Run `scan` (with optional `--extra-rules <json>`, `--json`, `--strict`), `status` (detects overlapping global `workflow-hygiene-command-guard` hooks), or `stats` (aggregates secret-redacted `audit.jsonl` triggers and `last-seen.json` liveness across CLI/App/IDE surfaces).

> **Soft Rollout & Platform Note:** Set `AGY_GUARDRAILS_MODE=audit` for low-friction pass-through (`{"decision":"allow"}`, no command rewrites) while keeping offline `/guardrails scan` enabled. Under Antigravity Auto mode, returning `allow` does not override host-initiated auto-review prompts (`#2338`).

## Configuration (`.agents/guardrails.json` or Env)

| Env Variable | Default | Purpose |
| --- | --- | --- |
| `AGY_GUARDRAILS_MODE` | `enforce` | `enforce` \| `audit` \| `off` |
| `AGY_GUARDRAILS_PASS_DECISION` | `allow` | `allow` \| `ask` |
| `AGY_GUARDRAILS_REWRITE` | `1` | Set to `0` to disable noisy-command `overwrite` |
| `AGY_GUARDRAILS_CLOBBER` | `1` | Set to `0` to disable dirty/shrink overwrite guard |
| `AGY_GUARDRAILS_CLOBBER_RATIO` | `0.5` | Fractional non-empty line drop threshold triggering anti-clobber |
| `AGY_GUARDRAILS_SECRETS` | `1` | Set to `0` to disable secret leak gate |
| `AGY_GUARDRAILS_SENSITIVE_FILES` | `1` | Set to `0` to disable sensitive filename escalation |
| `AGY_GUARDRAILS_DESTRUCTIVE` | `1` | Set to `0` to disable destructive command escalation |
| `AGY_GUARDRAILS_AUDIT_LOG` | `PLUGIN_DATA/audit.jsonl` | Custom audit JSONL path, or `0` to disable `audit.jsonl` ring telemetry |

## Development & Verification

```bash
biome ci --error-on-warnings .
node --test tests/*.test.mjs
agy plugin validate .
# On agy >= 1.5, you can also fail on warnings with:
# agy plugin validate . --strict
```
