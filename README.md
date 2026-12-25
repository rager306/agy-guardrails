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
3. **Destructive Command Escalation (`decision: "force_ask"`):** Prompts before `rm -rf` (exempting strictly scoped single-command `/tmp/<safe-subpath>` scratch cleanup with no wildcards, traversal, or shell operators), `git push --force`, `git reset --hard`, `git clean -f`, `DROP TABLE`, `TRUNCATE TABLE`, or `Remove-Item -Recurse -Force`.
4. **Dirty-File, Large-Shrink & Full-Rewrite Anti-Clobber (`decision: "force_ask"`):** Prompts when a full file overwrite targets a tracked file with uncommitted git edits (skipping untracked `??` new files unless shrinking or large), shrinks an existing file by `> 50%`, or rewrites an existing `>= 500`-line file wholesale (steering toward targeted `edit_file` diffs).
5. **Conservative Noisy-Command Output Bounding (`decision: "allow"` + `overwrite`):** Adds `--compact`, `-L error`, `--max-count 20 --max-columns 240 --max-columns-preview` (for `rg`, preventing multi-file and minified-line spills), `-m 80`, `-n 40`, or `-q` on simple non-chained commands (`gh run watch`, `cargo deny`, `rg`, `git grep`, `grep`, `git log`, `docker compose pull`).
6. **Opt-in Holdout Stage Write-Lock (`.agents/.stage`):** When a workspace creates `.agents/.stage` (`{ "stage": "green", "lockedPaths": ["^tests/"] }` or plain stage name paired with `stageLockedPaths` in `.agents/guardrails.json`), writes or edits targeting locked holdout paths are blocked with `decision: "deny"` (`stage-locked-path`, `0 ms` overhead when `.agents/.stage` is absent).
7. **Opt-in `gemini-decision-2` Gray-Zone Verifier (`AGY_GUARDRAILS_DECISION_GATE=on` or `~/.gemini/config/decision.json` `guardrailsGrayZone.enabled: true`):** Adds zero latency (`0 ms` / `$0`) on clear `allow` paths, hard `deny` rules (secrets, `denyPaths`, `denyCommands`, `git-hook-bypass`), and `sensitive-file` writes. On ambiguous `force_ask` hits (e.g., `rm -rf`, `config-tampering`, anti-clobber), runs one bounded (`<= 2.2 s`) redacted `v1beta/decisions` call (`is_benign_false_positive` + `is_destructive_or_injection` + `risk_level`): escalates malicious/prompt-injected actions to `deny`, optionally downgrades high-confidence localized false positives (`rm -rf ./dist`) to `allow`, and always fails closed to `force_ask` on timeout or API error.
8. **Offline `/guardrails` CLI (`scripts/guard-cli.mjs`):** Run `scan` (with optional `--extra-rules <json>`, `--json`, `--strict`), `status` (detects overlapping global `workflow-hygiene-command-guard` hooks), or `stats` (aggregates secret-redacted `audit.jsonl` triggers and `last-seen.json` liveness across CLI/App/IDE surfaces).

> **Soft Rollout & Platform Note:** Set `AGY_GUARDRAILS_MODE=audit` for low-friction pass-through (`{"decision":"allow"}`, no command rewrites) while keeping offline `/guardrails scan` enabled. Under Antigravity Auto mode, returning `allow` does not override host-initiated auto-review prompts (`#2338`). Note upstream `#2739`: native `/swarm` workers skip installed plugin `hooks.json` (only standalone `~/.gemini/config/hooks.json` or `.agents/hooks.json` run inside `/swarm`), and non-admin hooks fail open on crash/timeout (`#2758`, so `agy-guardrails` always exits `0` with an explicit JSON `decision`).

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
| `AGY_GUARDRAILS_DECISION_GATE` | `off` | Set to `on` (or `guardrailsGrayZone.enabled: true` in `~/.gemini/config/decision.json`) for opt-in `gemini-decision-2` gray-zone `force_ask` verification (reads API key from `GEMINI_API_KEY` / `apiKeyEnv`, with optional user-global `"apiKeyEnvFile"` fallback) |

## Development & Verification

```bash
biome ci --error-on-warnings .
node --test tests/*.test.mjs
agy plugin validate .
# On agy >= 1.5, you can also fail on warnings with:
# agy plugin validate . --strict
```
