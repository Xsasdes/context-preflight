# Changelog

All notable changes to `context-preflight` will be documented in this file.

## [0.1.0] - 2026-12-24
### Added
- Zero-dependency Node.js 20+ ESM CLI (`context-preflight`) supporting directory/file scans, `--staged`, `--diff`, `--stdin`, `--clipboard`, and `--claude-hook`.
- Five deterministic built-in rules covering raw `stream-json`/JSONL transcripts and SQL dumps, oversized/repetitive noisy logs, known secret prefixes, high-entropy assignments (including JSON quoted fields), and unofficial endpoint/proxy overrides.
- Versioned, community-maintainable rulepack (`rulepacks/community-default.json`) with multi-signal `window-cluster` matching, including `CLAUDE.md`/instruction destructive-framing detection (advisory-only, not auto-suggested for `.claudeignore`).
- Transparent `.claudeignore` / `.geminiignore` workflow (`--suggest-ignore` and confirmation-gated `--apply-ignore` with managed comment blocks).
- Claude Code Hook exit code convention (`0` pass, `1` warn, `2` block, `3` tool error) with best-effort `--fail-open` safety.
- Local-only Layer 2 semantic review preview (`--review-preview`, 0 network calls, lines containing potential secrets excluded).
- Bilingual documentation (`README.md`, `README.zh-CN.md`), GitHub Actions CI, and dual-track community issue templates.

### Security & Hardening
- Unified credential redaction across terminal reports, JSON output, hook feedback, and `--review-preview` payloads, plus same-line secret isolation so lines containing potential secrets are never leaked through non-secret findings.
- Hardened `.claudeignore` / `.geminiignore` updates with symlink rejection, target identity validation (`lstat`/TOCTOU checks), and atomic temporary-file replacement.
- Enforced bounded resource limits and timeouts across directory scans (per-file bytes, total bytes, file count), `--stdin` reads, and `--claude-hook` execution, with explicit `incomplete` / `skippedFiles` reporting when items are skipped.
- Implemented tool-aware Claude Code Hook routing (`Read` / `Write` / `Edit` / `Bash`) that avoids blocking old-secret removal on `Edit`, validates `Read` target line ranges directly, and prevents repo configs or inline comments from disabling built-in secret rules in hook mode.
- Hardened Git diff collection with state-machine diff parsing and safe `git` argument handling (`--` separators and ref validation).
- Added default skipping for 14 common package lockfiles and hierarchical `.gitignore` loading while skipping symlinks by default.
- Tightened CLI help, `SECURITY.md`, `package.json`, and bilingual READMEs with objective engineering descriptions and explicit known limitations.
