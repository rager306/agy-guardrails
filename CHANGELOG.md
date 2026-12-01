# Changelog

All notable changes to `agy-guardrails` are documented in this file.

## [0.1.0] - 2026-12-01

### Added
- Initial standalone zero-dependency Node.js `>= 20` ESM release of `agy-guardrails` (0 MCP servers, 0 custom agents, 0 `always_on` rules).
- `PreToolUse` guardrail hook (`scripts/guard-hook.mjs`) with explicit `{"decision":"allow"}` fail-open semantics: secret/PEM leak blocker, sensitive file escalation, destructive command escalation, dirty-file/large-shrink anti-clobber guard, and conservative noisy-command `overwrite`.
- `/guardrails` skill and offline `scan` / `status` CLI (`scripts/guard-cli.mjs`) with `--extra-rules` extensibility, `EPIPE` handling, and overlap detection for `workflow-hygiene-command-guard`.
- Cross-platform Ubuntu + Windows GitHub Actions CI and full TDD suite.
