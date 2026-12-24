# context-preflight — Project Context

## Overview
Local CLI for detecting potential credential leaks, oversized logs, and unrelated files before sharing context with AI coding assistants (pure Node.js >=20 ESM, zero third-party dependencies). Previews and generates `.claudeignore` / `.geminiignore` rules without modifying source text.

## Repository Layout
- `bin/context-preflight.js`: CLI executable entry point.
- `src/index.js`: Public library exports.
- `src/core/`: `engine.js` (rule runner, streaming session & exit codes), `rulepack.js` (JSON rulepack loader/compiler with repo-root & regex boundaries), `ignore.js` (hierarchical `.gitignore`/`.claudeignore` matcher & atomic symlink-safe managed block updater), `redact.js` (unified secret masking & display sanitization), `reviewer.js` (Stage 1 local preview contract excluding secret-bearing lines).
- `src/rules/`: Built-in deterministic rules (`context-raw-dump.js`, `context-bloat.js`, `secret-patterns.js`, `secret-high-entropy.js`, `env-proxy-override.js`).
- `src/cli/`: `main.js` (argument parsing & workflows), `sources.js` (bounded file walker, state-machine git diff, stdin/clipboard with caps & timeouts), `hook.js` (Experimental tool-aware Claude Code Hook adapter with best-effort fail-open), `format.js` (pretty & suggest-ignore output with `incomplete` reporting).
- `rulepacks/community-default.json`: Versioned community heuristic rulepack (`context-preflight-rulepack/v1`).
- `policy-fixtures/`: Synthetic benign fixtures (isolated via `.claudeignore` & `.geminiignore`).
- `test/`: `node:test` suites (`engine.test.js`, `ignore.test.js`, `hook.test.js`, `cli.test.js`, `security-regression.test.js` — 35+ tests).

## Exit Code Contract
- `0`: No warn/block findings (`summary.outcome` distinguishes `pass`, `incomplete`, `fail-open`)
- `1`: Warn / isolation recommended (non-blocking)
- `2`: High-risk block (`--block-on`, native Claude Code Hook block code)
- `3`: CLI/runtime error (`0` when `--fail-open` or `--claude-hook` is active)

## Verification Commands
- `npm test`: Run all 35+ unit, integration, and security regression tests.
- `npm run self-check`: Dogfooding scan (`node bin/context-preflight.js . --block-on warn`, must exit `0` with 0 findings).
- `node bin/context-preflight.js policy-fixtures/ --no-ignore`: Inspect synthetic fixtures (expected exit `1`).

## Status & Roadmap
- [x] Stage 1 (MVP + Security Hardening & Copy Tightening): Core engine, 5 built-in rules, 5 community rulepack rules, unified redaction & same-line isolation, atomic symlink-safe ignore updates, bounded limits/timeouts, tool-aware Experimental Claude Code Hook + fail-open, state-machine git diff, 14 lockfiles & hierarchical `.gitignore`, 35+ tests, CI, issue templates, objective bilingual READMEs & `SECURITY.md`. Ready for final sign-off and npm `v0.1.0` publish.
- [ ] Stage 2: Optional pluggable Layer 2 semantic reviewer (local Ollama / BYO-API) and remote versioned rulepack updates.
