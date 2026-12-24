# Security Policy

## Local-First Guarantees (Stage 1)
- `context-preflight` runs **100% locally** with zero third-party dependencies and makes **zero network calls**.
- External `--pack` files are parsed strictly as declarative JSON data (`context-preflight-rulepack/v1`); the CLI never evaluates external JavaScript from rulepacks.
- Matched secret snippets are redacted before being printed to terminal output, JSON reports, hook feedback, or `--review-preview` payloads.
- `--claude-hook` and `--fail-open` modes fail open on internal/parsing errors so tool bugs never lock users out of their editor or agent sessions.

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories (do **not** open a public issue containing live credentials or exploit details). Examples in scope:
- Secret redaction bypass (raw credential echoed to stdout/stderr/JSON).
- Arbitrary code execution or path traversal when reading configs, rulepacks, or ignore files.
- Accidental inclusion of unsafe payloads or real credentials in repository fixtures.
