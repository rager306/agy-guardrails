# Changelog

All notable changes to `agy-guardrails` are documented in this file.

## [0.7.1] - 2026-12-31

### Fixed
- **Raised `PreToolUse` hook timeout headroom (`hooks.json`):** Increased `hooks.json` `timeout` from `5s` to `10s` while keeping the internal JS watchdog and decision deadline at `4.5s`, preventing Node ESM cold-start spikes under CPU load from hitting Antigravity's fail-open hook timeout (`#2758`).

## [0.7.0] - 2026-12-30

### Added
- **Strict directory-segment boundary path prefix matching (`scripts/guard-paths.mjs`, `scripts/guard-policy.mjs`, `scripts/guard-hook.mjs`):**
  - Added cross-platform path normalization (`normalizePathForBoundary`) and segment-bounded prefix checks (`isPathWithinPrefix`, `matchesPathPattern`, `matchesAnyPathPattern`) across `denyPaths`, `stageLockedPaths`, and opt-in `exemptPaths` / `allowPaths` (scoped strictly to non-secret `sensitive-file` and anti-clobber prompts; never bypassing `denyPaths`, `stage-locked-path`, or `blockSecrets`).
  - Prevents sibling-prefix false matches (`plugins-evil/` vs `plugins/`, `src-old/` vs `src/`, `my-plugins/` vs `plugins/`) across POSIX and Windows (`/` vs `\`, case-insensitivity on `win32`, trailing slashes, and lexical `..` traversal) while preserving full regex rule compatibility.
  - Clean-room Node `>= 20` ESM implementation (segment-boundary path matching inspired by `Domush/antigravity-plugin-context-mode`, MIT).

## [0.6.1] - 2026-12-30

### Fixed
- **Policy regex/enum validation warnings (`scripts/guard-policy.mjs`, `scripts/guard-cli.mjs`):** Validated `denyCommands`, `denyPaths`, `sensitiveFilePatterns`, `mode`, and `profile` on load and surfaced `policyWarnings` via `getGuardrailsStatus`.
- **Audit target width, Decision 2 telemetry, and locked rotation (`scripts/guard-hook.mjs`, `scripts/guard-runtime.mjs`, `scripts/guard-decision.mjs`):** Widened redacted `audit.jsonl` command snippets from `72` to `240` chars, persisted `decisionGate.fallbackFrom` and `error`, guarded `trimAuditFileIfOversized` with an `O_EXCL` `.audit-trim.lock`, and honored shared `decision.json` `timeoutMs`.
- **Biome VCS ignore (`biome.json`):** Enabled `vcs.useIgnoreFile: true` and `!!**/.repowise`.

## [0.6.0] - 2026-12-25

### Added
- **Opt-in `.agents/.stage` holdout write-lock (`scripts/guard-policy.mjs`, `scripts/guard-hook.mjs`):** Supports `.agents/.stage` (JSON `{ "stage", "lockedPaths" }` or plain stage name paired with `stageLockedPaths` in `.agents/guardrails.json`) to block writes/edits to holdout test or spec paths (`stage-locked-path`, `decision: "deny"`) during GREEN implementation waves (`0 ms` when `.agents/.stage` is absent).

### Changed
- **Tighter `rg` multi-file & wide-line spill bounding (`scripts/guard-shell.mjs`):** Rewrites bare `rg` commands with `--max-count 20 --max-columns 240 --max-columns-preview` (skipping when `-M` / `--max-columns` is already supplied) so broad searches and minified single-line matches no longer trigger `>10 KiB` spills.
- **Antigravity `1.6.4` platform notes (`skills/guardrails/SKILL.md`, `README.md`):** Documented upstream `#2739` (`/swarm` workers skip plugin `hooks.json`) and `#2758` (non-admin hook fail-open on crash/timeout).

## [0.5.0] - 2026-12-22

### Changed
- **Eliminated untracked-file `dirty-file-overwrite` false positives (`scripts/guard-policy.mjs`):** `isFileGitDirty()` now checks tracked modified git entries (` M`, `M `, `MM`, etc.) and skips untracked `??` new files so agents rewriting newly created working files are not spammed with `force_ask`, while `large-shrink-overwrite` (`>50%`), `large-file-full-overwrite` (`>=500` lines), and tracked-file `dirty-file-overwrite` remain strictly enforced.
- **Scoped `/tmp/<subpath>` scratch carve-out for `rm-rf-danger` (`scripts/guard-shell.mjs`):** Added `isSafeScratchRmCommand()` allowing simple single-command `rm -rf /tmp/<safe-subpath>` cleanup (strictly no shell operators, no wildcards, no `..`, no bare `/tmp`) without interrupting autonomous waves, while keeping strict `force_ask` on workspace, home, chained, wildcard, or traversal deletions.

## [0.4.3] - 2026-12-20

### Fixed
- **Hyphenated kebab-slug `provider-token` false positives (`scripts/guard-policy.mjs`):** Tightened the `provider-token` prefix anchor from `\b` to `(?<![A-Za-z0-9_-])` so kebab-case identifiers containing `-sk-...` do not falsely trigger secret blocks while standalone provider tokens still deny.

### Changed
- **Modular decomposition of `scripts/guard-lib.mjs`:** Split the 1,211-line shared library into three zero-dependency ESM modules (`scripts/guard-runtime.mjs`, `scripts/guard-policy.mjs`, `scripts/guard-shell.mjs`) while preserving 100% of the 39 re-exported symbols on `scripts/guard-lib.mjs`.

## [0.4.2] - 2026-12-19

### Added
- **`gemini-decision-2 -> gemini-decision-1` fallback cascade & downgrade confidence guard (`scripts/guard-decision.mjs`):** Retries once on `gemini-decision-1` on HTTP `404`/`429` only when `>= 500ms` of timeout headroom remains (strictly fail-closed to `force_ask` otherwise), and requires calibrated `benignConfidence >= 0.72` (when reported) before auto-downgrading `force_ask` to `allow`.

## [0.4.1] - 2026-12-18

### Added
- **Optional `apiKeyEnvFile` fallback in shared `decision.json` (`scripts/guard-lib.mjs`):** `loadSharedDecisionConfig()` now supports an optional user-global `"apiKeyEnvFile"` path (absolute or `~/...`, rejecting relative paths, safe no-eval `.env`/`export KEY=...` parser) when `env[apiKeyEnv]` is unset in long-lived Herdr or IDE daemons; explicit process environment variables always take precedence and literal `apiKey` fields remain ignored.

## [0.4.0] - 2026-12-18

### Added
- **Opt-in `gemini-decision-2` gray-zone `PreToolUse` verifier (`scripts/guard-decision.mjs`, `handlePreToolUseAsync`):**
  - Adds zero latency (`0 ms` / `$0`) on clear `allow` paths, hard `deny` rules (`deny-path`, `deny-command`, secrets/PEM, `git-hook-bypass`, `strict` `config-tampering`), and `sensitive-file` credential writes.
  - Fires only on ambiguous `force_ask` hits when opted in via `AGY_GUARDRAILS_DECISION_GATE=on` or `guardrailsGrayZone.enabled: true` in `<GEMINI_HOME>/config/decision.json` (`~/.omp/agent/decision.json` fallback; literal `apiKey` fields are ignored and keys are read exclusively from `env[apiKeyEnv]`).
  - Runs one bounded (`<= 2.2 s`) redacted `v1beta/decisions` call (`is_benign_false_positive` + `is_destructive_or_injection` + `risk_level`): escalates malicious/prompt-injected commands to `deny`, downgrades high-confidence localized false positives (`rm -rf ./dist`, non-catastrophic rules only) to `allow`, records compact `decisionGate` metadata in `audit.jsonl`, and always fails closed to `force_ask` on error, timeout, or missing key.

## [0.3.3] - 2026-12-18

### Added
- **Secret-redacted `PreToolUse` audit ring (`PLUGIN_DATA/audit.jsonl` + `last-seen.json`):** `scripts/guard-hook.mjs` now logs rule triggers (in both `enforce` and `audit` modes) and noisy-command rewrites into a bounded `512 KiB` (`1,500`-line) `0600` JSONL ring under `PLUGIN_DATA` (or `AGY_GUARDRAILS_AUDIT_LOG=<path>`, disable with `0`), plus a 60s-throttled `last-seen.json` liveness marker. Secret hits never record command arguments, file contents, or full host paths.
- **Telemetry summary CLI (`guard-cli.mjs stats`):** Added `node scripts/guard-cli.mjs stats [--audit-file <path>] [--days <N>] [--limit <N>] [--json]` aggregating events and hook liveness across `antigravity-cli`, `antigravity`, and `antigravity-ide` `plugin_data/agy-guardrails` directories.

## [0.3.2] - 2026-12-10

### Fixed
- **Multi-edit `edit_file({ Edits })` secret/PEM bypass (`scripts/guard-hook.mjs`):** Updated `collectWriteText()` to inspect every `Replacement` / `ReplacementContent` item inside `args.Edits[]` (`agy >= 1.5.22`), preventing secrets or PEM private keys in batch edits from bypassing the leak gate.

### Documentation
- Documented `AGY_GUARDRAILS_MODE=audit` soft rollout, Antigravity Auto mode auto-review prompt behavior (`#2338`), and `agy >= 1.5.28` strict one-time `force_ask` confirmation in `README.md` and `skills/guardrails/SKILL.md`.

## [0.3.1] - 2026-12-08

### Added
- **Rewrite-only inline bypass (`# allow-raw` / `# allow-shell`):** `rewriteNoisyCommand()` skips noisy-command flag injection when a command carries `# allow-raw` or `# allow-shell`, while strictly preserving all security guards (`denyCommands`, secret leak checks, `git-hook-bypass`, and destructive commands).
- **Skill script external-host audit (`skill-undisclosed-url`, `INFO`):** `scanWorkspace()` in `scripts/guard-cli.mjs` flags external hostnames referenced in `skills/<name>/scripts/*` (or `.agents/skills/<name>/scripts/*`) that are not mentioned in the sibling `SKILL.md` (advisory `INFO` findings do not fail `--strict`).
- Documented explicit non-sandbox platform boundaries (`#575`, `#640`, IDE/ACP hook parity) in `skills/guardrails/SKILL.md`.

## [0.3.0] - 2026-12-07

### Added
- **Linter/formatter config protection (`config-tampering`):** Escalates edits to existing `.eslintrc*`, `eslint.config.*`, `.prettierrc*`, `prettier.config.*`, `biome.json`/`biome.jsonc`, `.ruff.toml`/`ruff.toml`, `.stylelintrc*`, and `.shellcheckrc` to `force_ask` while allowing first-time config creation and keeping `pyproject.toml` editable.
- **Git hook bypass blocker (`git-hook-bypass`):** Blocks `git commit --no-verify`, `git commit -n`, `git push --no-verify`, and `git -c core.hooksPath=...` (`deny` in `standard`/`strict`, `force_ask` in `minimal`).
- **Passive heredoc filtering (`stripPassiveHeredocs`):** Eliminates false positives on documentation/test heredocs (`cat << 'EOF'`, `tee << 'EOF'`) containing example destructive commands while failing closed on executable heredocs (`bash <<`) or unquoted command substitutions.
- **Profiles & per-rule disables:** Added `AGY_GUARDRAILS_PROFILE=minimal|standard|strict` and `AGY_GUARDRAILS_DISABLED_RULES` (plus `.agents/guardrails.json` `profile` & `disabledRules`).

### Security & Hardening
- Removed workspace-relative `.agents/plugins/agy-guardrails` and `.` fallbacks from `hooks.json` inline ESM loader.
- Added bounded `readBoundedStdin()` (`2 MiB`) and `unref()`'d Windows/POSIX `installHookWatchdog()` in `guard-lib.mjs` / `guard-hook.mjs`, preserving explicit `{"decision":"allow"}` fail-open semantics under `agy >= 1.5.25`.

## [0.2.0] - 2026-12-03

### Added
- Added `large-file-full-overwrite` anti-clobber guard (`>= 500` lines -> `force_ask`), declarative `denyCommands` / `denyPaths` (including workspace-relative anchored paths), and `git log` -> `-n 40` rewrite.

### Fixed
- Fixed quoted `git -C "/my repo" push --force` bypass in `stripQuotedSegments()`.

## [0.1.0] - 2026-12-01

### Added
- Initial standalone zero-dependency Node.js `>= 20` ESM release of `agy-guardrails` (0 MCP servers, 0 custom agents, 0 `always_on` rules).
- `PreToolUse` guardrail hook (`scripts/guard-hook.mjs`) with explicit `{"decision":"allow"}` fail-open semantics: secret/PEM leak blocker, sensitive file escalation, destructive command escalation, dirty-file/large-shrink anti-clobber guard, and conservative noisy-command `overwrite`.
- `/guardrails` skill and offline `scan` / `status` CLI (`scripts/guard-cli.mjs`) with `--extra-rules` extensibility, `EPIPE` handling, and overlap detection for `workflow-hygiene-command-guard`.
- Cross-platform Ubuntu + Windows GitHub Actions CI and full TDD suite.
