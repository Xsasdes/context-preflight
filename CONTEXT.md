# context-preflight — Project Context

## Overview
Local-first preflight linter and `.claudeignore` discovery tool (pure Node.js >=20 ESM, zero third-party dependencies) to prevent safety-classifier false positives and session poisoning in Claude Code & LLM agent workflows.

## Repository Layout
- `bin/context-preflight.js`: CLI executable entry point.
- `src/index.js`: Public library exports.
- `src/core/`: `engine.js` (rule runner & exit codes), `rulepack.js` (JSON rulepack loader/compiler), `ignore.js` (`.gitignore`/`.claudeignore` matcher & managed block updater), `redact.js` (secret masking), `reviewer.js` (Stage 1 local preview contract).
- `src/rules/`: Built-in deterministic rules (`context-raw-dump.js`, `context-bloat.js`, `secret-patterns.js`, `secret-high-entropy.js`, `env-proxy-override.js`).
- `src/cli/`: `main.js` (argument parsing & workflows), `sources.js` (files/git diff/stdin/clipboard), `hook.js` (Claude Code Hook adapter with strict fail-open), `format.js` (pretty & suggest-ignore output).
- `rulepacks/community-default.json`: Versioned community heuristic rulepack (`context-preflight-rulepack/v1`).
- `policy-fixtures/`: Synthetic benign fixtures (isolated via `.claudeignore` & `.geminiignore`).
- `test/`: `node:test` suites (`engine.test.js`, `ignore.test.js`, `hook.test.js`, `cli.test.js`).

## Exit Code Contract
- `0`: Pass
- `1`: Warn / isolation recommended (non-blocking)
- `2`: High-risk block (`--block-on`, native Claude Code Hook block code)
- `3`: CLI/runtime error (`0` when `--fail-open` or `--claude-hook` is active)

## Verification Commands
- `npm test`: Run all unit and integration tests.
- `npm run self-check`: Dogfooding scan (`node bin/context-preflight.js . --block-on warn`, must exit `0`).
- `node bin/context-preflight.js policy-fixtures/ --no-ignore`: Inspect synthetic fixtures (expected exit `1`).

## Status & Roadmap
- [x] Stage 1 (MVP): Core engine, 5 built-in rules, 5 community rulepack rules, Claude Code Hook + fail-open, `.claudeignore`/`.geminiignore` updater, tests, CI, issue templates, bilingual READMEs.
- [ ] Stage 2: Optional pluggable Layer 2 semantic reviewer (local Ollama / BYO-API) and remote versioned rulepack updates.
