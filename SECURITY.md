# Security Policy

## Local-First Design & Boundaries (Stage 1)
- `context-preflight` runs locally using Node.js 20+ built-ins with zero third-party dependencies and makes no network calls in Stage 1.
- External `--pack` files are parsed as declarative JSON (`context-preflight-rulepack/v1`) with strict rule ID charset validation; the CLI does not execute external JavaScript from rulepacks. Repository-level `.context-preflight.json` configs and rulepacks are restricted to regular files inside the repository root (rejecting symlinked files and symlinked ancestor directories) and repo rulepacks cannot compile arbitrary regular expressions.
- Reports replace snippets on detected secret lines with fixed placeholders. HTTP(S) user information may contain punctuation such as commas, parentheses and semicolons even between adjacent URLs. Review previews exclude flagged lines. Filenames with suspected credentials or control characters are omitted from ignore suggestions. **Treat reports and hook logs as sensitive** because heuristic detection can miss credentials.
- The launch directory bounds file scans and hook `Read` targets. The hook event's `cwd` only resolves relative paths. Targets outside the root and symlinks below it, including parent symlinks, are skipped. Ignore updates verify target identity and content hash before atomic replacement.
- File scans, stdin and hook reads accept UTF-8 and BOM-marked UTF-16 LE/BE. UTF-32 BOMs, malformed text and suspected binary data cause incomplete checks. Standard JSON reports expose `summary.incomplete` and `skippedFiles`. Hook stderr reports decoding skips by reason code without the path or file contents. Raw bytes count toward read limits before decoding. The hook timeout applies to stdin.
- `--claude-hook` decouples built-in secret checks from repository configs/rulepacks, ignores repo budget/timeout overrides, explicitly reports incomplete inspections on `stderr`, and makes a best-effort attempt to fail open on runtime or parsing errors so tool failures do not block normal sessions.

## Known Limitations
- Findings may contain both false positives and false negatives.
- Writing rules to `.claudeignore` or `.geminiignore` does not guarantee that a given client or host will enforce them.
- `context-preflight` does not predict or guarantee how any model provider's safety or policy systems will behave.

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories (do **not** open a public issue containing live credentials or exploit details). Examples in scope:
- Credential redaction bypass (raw secret echoed to stdout, stderr, JSON, or review preview).
- Arbitrary code execution, symlink escape, or path traversal when reading configs, rulepacks, or updating ignore files.
- Accidental inclusion of unsafe payloads or real credentials in repository fixtures.
