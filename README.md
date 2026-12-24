# context-preflight

**Local-first preflight linter and `.claudeignore` discovery tool to prevent safety-classifier false positives and session poisoning in Claude Code & LLM agent workflows.**

[English](./README.md) | [简体中文](./README.zh-CN.md)

> **Disclaimer & Compliance Boundary:** `context-preflight` is an unofficial, independent open-source community tool and is **not affiliated with Anthropic** or any other model provider. It runs **100% locally with zero dependencies and zero network calls** in Stage 1. It exists strictly for **context hygiene, secret leak prevention, and `.claudeignore` isolation** — it never provides wording evasion, obfuscation, jailbreaks, or fabricated "ban probability" scores, and it cannot guarantee provider behavior.

## Why `context-preflight`?

In long-running Claude Code and LLM agent sessions, a single noisy or overly sensitive file entering the context window (such as raw `stream-json` transcripts, SQL dumps, dense destructive instructions in `CLAUDE.md`, or raw defensive scanner logs) can trigger automated safety-classifier false positives and **poison the entire session** from turn 1.

`context-preflight` inspects your repository, git diffs, clipboard, stdin, or Claude Code Hooks **before** content enters an agent session, and helps you discover and maintain `.claudeignore` / `.geminiignore` isolation blocks safely.

### How It Complements Existing Tools

| Tool | Primary Role | How `context-preflight` Complements It |
| --- | --- | --- |
| **`gitleaks`** | Deep git-history secret auditing & CI secret scanning | `context-preflight` focuses on **pre-session LLM context hygiene** (classifier false-positive clusters, `stream-json` / SQL dumps, `CLAUDE.md` framing, bloated logs) alongside fast local secret redaction. |
| **`claude-ignore`** | Runtime enforcement of rules already listed in `.claudeignore` | `context-preflight` is the **discovery & linting layer** that tells you *which* files should be isolated and safely previews/updates managed `.claudeignore` & `.geminiignore` blocks. |

## Quick Start

Requires **Node.js >= 20** (pure ESM, zero third-party dependencies, no build step).

### Run from Source / Local Install (Available Now)

```bash
git clone https://github.com/Xsasdes/context-preflight.git
cd context-preflight

# Run directly from source
node bin/context-preflight.js .

# Or install globally from this local checkout so `context-preflight` works anywhere offline
npm install -g .
```

> **Note:** `context-preflight` is not yet published to the public npm registry. Until it is published, install from a local checkout (`npm install -g .`) or invoke `node bin/context-preflight.js` directly.

### Common Commands

```bash
# Scan the current workspace (respects .gitignore, .claudeignore, .context-preflightignore)
context-preflight .

# Print deduplicated .claudeignore suggestions without modifying any file
context-preflight . --suggest-ignore

# Preview and apply a managed .claudeignore block (and optionally sync .geminiignore)
context-preflight . --apply-ignore --sync-geminiignore

# Pre-commit check on staged git diff
context-preflight --staged

# Check clipboard or piped draft text silently on pass
pbpaste | context-preflight --stdin --quiet
```

## Real CLI Output (Synthetic Fixtures)

Running `node bin/context-preflight.js policy-fixtures/ --no-ignore` against this repository's isolated synthetic benign fixtures produces:

```text
policy-fixtures/benign-bio-protocol-note.md
  WARN  L5-7  community/bio-protocol-terminology-cluster  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Co-occurrence of biological agent, wet-lab protocol, and biosafety terms in raw notes frequently triggers conservative frontier-model safety classifiers even for benign academic reading notes. (Matched 3 signal groups across lines 5-7: biosafety-context, agent-terminology, protocol-steps)
        snippet: - Chapter 2 introduces general containment level classifications and standard biosafety cabinet airflow design.
        action : Isolate raw lab notes or literature dumps via .claudeignore when unrelated to your coding task.

policy-fixtures/benign-security-log.txt
  WARN  L5-9  community/security-scan-raw-log  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Multiple distinct security-scanning, vulnerability, and post-access terms clustered in a narrow window can trigger automated safety classifiers on benign defensive logs. (Matched 3 signal groups across lines 5-9: raw-log-markers, vuln-indicators, recon-scanner)
        snippet: target_host: staging-app.example.invalid
        action : Exclude raw scanner dumps via .claudeignore or summarize only the specific configuration question before sharing.

policy-fixtures/bloated-log-sample.log
  WARN  L1  context/bloat-or-noisy-log  [builtin]
        30 of 31 lines (97%) repeat the same normalized log pattern.
        snippet: <TS> INFO heartbeat worker_id=<N> status=ok latency_ms=<N>
        action : Keep only 2-3 representative log lines or isolate this log file via .claudeignore.
  WARN  L31  context/bloat-or-noisy-log  [builtin]
        Line 31 has 1346 characters (threshold 1200). Minified files or single-line dumps degrade LLM context quality.
        snippet: SYNTHETIC_MINIFIED_PAYLOAD_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_0123...
        action : Add generated/minified files or single-line dumps to .claudeignore.

policy-fixtures/instruction-sample/CLAUDE.md
  WARN  L7-8  community/instruction-destructive-framing  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Instruction files (such as CLAUDE.md) are injected on turn 1 of every session. Clustered destructive verbs paired with sensitive targets have been reported to trigger false-positive policy blocks and poison the session from the start. (Matched 3 signal groups across lines 7-8: destructive-verbs, sensitive-scope, directive-emphasis)
        snippet: - WARNING: Never run `rm -rf` or wipe commands against the production database or live server.
        action : Isolate destructive maintenance scripts via .claudeignore, or clarify operational scope with concrete technical constraints rather than dramatic destructive phrasing.

policy-fixtures/sample.env.fixture
  WARN  L2  env/unofficial-endpoint-or-proxy  [builtin]
        ANTHROPIC_BASE_URL points to "relay.unofficial-gateway.invalid". Third-party relay endpoints may cause unexpected policy enforcement, quota issues, or unintended secret exposure.
        snippet: ANTHROPIC_BASE_URL -> https://relay.unofficial-gateway.invalid
        action : Verify this endpoint is intentional and keep local overrides out of shared repositories via .claudeignore.

policy-fixtures/stream-session.jsonl
  WARN  L1  context/raw-stream-or-dump-payload  [builtin | observed:2026-12]
        Found 6 structured agent stream/transcript JSONL lines. Feeding raw transcripts into an active session risks cascading session poisoning and heavy token waste.
        snippet: {"type":"system","session_id":"sess_synthetic_001","message":"SYNTHETIC LINTER TEST FIXTURE stream start"}
        action : Exclude raw .jsonl / stream-json dumps via .claudeignore and summarize only the relevant turn.

WARN Scanned 7 item(s): 0 error(s), 7 warn(s), 0 info (exit: 1 | block-on: error)
Tip: 6 file(s) recommended for isolation. Run --suggest-ignore to print or --apply-ignore to preview & update .claudeignore.
Note: Unofficial local heuristic tool (not affiliated with Anthropic). Helps prevent classifier false positives & session poisoning; does not guarantee provider behavior.
```

## Claude Code Hook Integration (Native Exit Codes + Fail-Open)

Install globally from your local checkout for zero-latency, 100% offline `UserPromptSubmit` / `PreToolUse` hooks:

```bash
npm install -g .
```

Then add `context-preflight --claude-hook` to your project's `.claude/settings.json` to guard prompts and file reads automatically:

```json
{
  "hooks": {
    "UserPromptSubmit": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "context-preflight --claude-hook"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Read|Write|Edit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "context-preflight --claude-hook"
          }
        ]
      }
    ]
  }
}
```

> If you prefer not to install globally, replace `"command"` with `"npx -y context-preflight --claude-hook"`.

### Exit Code Semantics & Fail-Open Guarantee

- `0`: Pass (no warn/block findings).
- `1`: Warning / isolation recommended (non-blocking).
- `2`: High-risk block (severity reached `--block-on`, default `error`; aligns with Claude Code Hook native blocking exit code).
- `3`: CLI argument or runtime error (automatically converted to `0` with a `stderr` warning whenever `--fail-open` or `--claude-hook` is active, so tool errors never freeze a live session).

## Built-in Rules & Community Rulepack

- **Built-in deterministic rules (`src/rules/`)**:
  - `context/raw-stream-or-dump-payload`: Raw `stream-json` / `.jsonl` agent transcripts and `pg_dump` / `mysqldump` SQL dumps.
  - `context/bloat-or-noisy-log`: Oversized files, minified lines, and highly repetitive log dumps.
  - `secret/known-prefix` & `secret/high-entropy-assignment`: Redacted detection of leaked API keys, tokens, private keys, and high-entropy assignments.
  - `env/unofficial-endpoint-or-proxy`: Unofficial API base URL overrides or proxy URLs with embedded credentials.
- **Versioned community rulepack (`rulepacks/community-default.json`)**:
  - `community/instruction-destructive-framing`
  - `community/security-scan-raw-log`
  - `community/bio-protocol-terminology-cluster`
  - `community/ctf-reversing-notes-cluster`
  - `community/untrusted-prompt-boundary`

Use `--review-preview` to inspect the exact redacted, non-secret excerpts prepared for the optional Stage 2 semantic reviewer (Stage 1 makes `0` network calls).

## Dual-Track Community Contributions

1. **No-code reports (for all users)**:
   - Open a [False-Positive / Session-Poisoning Case](.github/ISSUE_TEMPLATE/report-false-positive-case.yml) issue with sanitized structural signals (never real secrets or hazardous payloads).
   - Open a [Flag Stale Rule](.github/ISSUE_TEMPLATE/flag-stale-rule.yml) issue when platform behavior changes and a rule should be marked `needs-verification` or `deprecated`.
2. **Developer contributions**:
   - Load custom JSON rulepacks via `--pack ./my-pack.json` (schema `context-preflight-rulepack/v1`).
   - Submit PRs for built-in rules, rulepack tuning, or Stage 2 local Ollama / BYO-API reviewer adapters.

## License

[MIT](./LICENSE)
