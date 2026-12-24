# Changelog

All notable changes to `context-preflight` will be documented in this file.

## [0.1.0] - 2026-12-24
### Added
- Zero-dependency Node.js 20+ ESM CLI (`context-preflight`) supporting directory/file scans, `--staged`, `--diff`, `--stdin`, `--clipboard`, and `--claude-hook`.
- Five deterministic built-in rules covering raw `stream-json`/JSONL transcripts and SQL dumps, oversized/repetitive noisy logs, known secret prefixes, high-entropy assignments, and unofficial endpoint/proxy overrides.
- Versioned, community-maintainable rulepack (`rulepacks/community-default.json`) with multi-signal `window-cluster` matching, including `CLAUDE.md`/instruction destructive-framing detection.
- Transparent `.claudeignore` / `.geminiignore` workflow (`--suggest-ignore` and confirmation-gated `--apply-ignore` with managed comment blocks).
- Claude Code Hook exit code convention (`0` pass, `1` warn, `2` block, `3` tool error) with strict `--fail-open` safety.
- Local-only Layer 2 semantic review preview (`--review-preview`, 0 network calls, deterministic secrets excluded).
- Bilingual documentation (`README.md`, `README.zh-CN.md`), GitHub Actions CI, and dual-track community issue templates.
