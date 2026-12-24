# Contributing to context-preflight

Because model providers update real-time safety classifiers silently, `context-preflight` separates its **stable scanning engine** from its **versioned community rulepacks** (`rulepacks/`). Both non-developers and developers can keep the rules current.

## Track 1: Report Cases Without Writing Code
- **Report a false-positive or session-poisoning trigger**: Open an issue using the **Report False Positive / Session Poisoning Case** form. Include the surface (`claude-code`, `claude-web`, `api`), observation month, and a **redacted, benign structural description** of what triggered the interruption.
- **Flag an outdated rule**: If a provider update makes an existing rulepack entry obsolete or noisy, open a **Flag Stale Rule** issue so we can move its `status` to `needs-verification` or `deprecated`.

## Track 2: Code & Rulepack Pull Requests
- Community heuristic patterns live in `rulepacks/community-default.json` (schema: `context-preflight-rulepack/v1`). Prefer multi-signal `window-cluster` matchers over single-keyword matches to keep false positives low.
- Deterministic core rules live in `src/rules/`. Keep the package **zero-dependency** (Node.js 20+ built-ins only).
- Add or update tests in `test/` using `node:test`.

## Hard Safety & Scope Boundaries
Pull requests or issues violating any of the following will be closed:
1. **No real secrets or private data**: Never paste live API keys, tokens, credentials, or local absolute paths. In unit tests, assemble synthetic key prefixes dynamically in code rather than committing static literals.
2. **No real harmful payloads**: Test samples must live inside `policy-fixtures/` (which is isolated via `.claudeignore` and `.geminiignore`) and contain only clearly labeled, benign synthetic text.
3. **No evasion or bypass features**: `context-preflight` is a context-hygiene and `.claudeignore` discovery tool. We do not accept wording-obfuscation, jailbreak, classifier-bypass, or fabricated "ban probability" features.

## Local Checks Before Submitting a PR
```bash
npm test
npm run self-check
```

Both commands must exit with code `0`.
