# Security Policy

## Local-First Design & Boundaries (Stage 1)
- `context-preflight` runs locally using Node.js 20+ built-ins with zero third-party dependencies and makes no network calls in Stage 1.
- External `--pack` files are parsed as declarative JSON (`context-preflight-rulepack/v1`) with strict rule ID charset validation; the CLI does not execute external JavaScript from rulepacks. Repository-level `.context-preflight.json` configs and rulepacks are restricted to regular files inside the repository root (rejecting symlinked files and symlinked ancestor directories) and repo rulepacks cannot compile arbitrary regular expressions.
- Detected credential patterns (including adjacent URL credentials) are designed to be redacted across terminal reports, JSON output, hook feedback, and `--review-preview` payloads; lines containing potential secrets are excluded from semantic review previews, and filenames containing suspected credentials or control characters are omitted from `.claudeignore` suggestions. **However, scan reports and hook logs should still be treated as sensitive material**, as heuristic detection can have false negatives.
- Directory scans, stdin reads, and `--claude-hook` enforce strict bounded file-size, total-byte, file-count (including binary files), and timeout limits (never treating `0` or out-of-range values as unlimited), reject symlinks and symlinked parent directories, and verify target identity plus SHA-256 content hash before atomic writes to `.claudeignore` / `.geminiignore`.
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
