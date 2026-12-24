# context-preflight

**Local CLI for detecting potential credential leaks, oversized logs, and unrelated files before sharing context with AI coding assistants.**  
Preview and generate `.claudeignore` / `.geminiignore` rules without modifying your source text.

[English](./README.md) | [简体中文](./README.zh-CN.md)

> **Disclaimer & Scope:** `context-preflight` is an unofficial, independent open-source community tool and is **not affiliated with Anthropic** or any other model provider. Stage 1 runs locally with zero third-party dependencies and makes no network calls. It exists strictly for **local context hygiene, potential credential alerts, and ignore-rule discovery** — it never provides wording evasion, obfuscation, jailbreaks, or policy-bypass features.
>
> **Known Limitations (please note):**
> - Findings may contain **both false positives and false negatives**; treat scan reports and hook logs as sensitive material.
> - Updating `.claudeignore` / `.geminiignore` only writes config files; **whether ignore rules are enforced depends on your client**.
> - This tool **does not predict or guarantee** how any model provider's safety or policy systems will behave; community rulepacks are heuristic signals that require human review.

---

## 3 Categories It Checks Locally

1. **Potential Credentials & Custom Proxy Configs**  
   Flags common API key prefixes, private key headers, high-entropy credential assignments (including JSON fields), and unofficial API base URLs or proxy URLs with embedded credentials. Reports replace snippets on detected secret lines with placeholders, including when HTTP(S) credentials contain punctuation or URLs appear side by side. Review previews exclude these lines.
2. **Oversized Files & Noisy Raw Dumps**  
   Surfaces oversized text files, minified single-line payloads, repetitive heartbeat logs, raw `stream-json` / `.jsonl` agent transcripts, and SQL database dumps. *(14 common lockfiles such as `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock`, as well as symlinks, are skipped by default.)*
3. **Community Heuristic Signals for Noisy or Sensitive Context (for Human Review)**  
   Uses a versioned community rulepack to surface raw security scanner logs, wet-lab reading notes, untrusted prompt-boundary text, and clustered destructive phrasing in `CLAUDE.md` or maintenance scripts so you can decide whether to isolate or trim them.

---

## 30-Second Quick Start (3 Everyday Commands)

Requires **Node.js 20+** (pure ESM, zero third-party dependencies).

### Option 1: Via npm (recommended)
```bash
# Run directly without installing
npx context-preflight@0.1.0 .

# Or install globally for everyday use
npm install -g context-preflight
```

<details>
<summary>Developers / Install locally from source</summary>

```bash
git clone https://github.com/Xsasdes/context-preflight.git
cd context-preflight
npm install -g .
# Or run directly without installing: node bin/context-preflight.js .
```

</details>

### 3 Everyday Commands
```bash
# 1) Before pasting a long draft into a web AI / desktop client: check your clipboard
context-preflight --clipboard

# 2) Before letting a local AI agent read your repo: scan the current folder (in CI/scripts, always pass "." explicitly)
context-preflight .

# 3) Preview & update .claudeignore (shows exact managed comment block, verifies file hash before atomic write, omits sensitive filenames, and refuses symlink targets)
context-preflight . --apply-ignore
```

### Example Output (from Isolated Synthetic Fixtures)

```text
policy-fixtures/instruction-sample/CLAUDE.md
  WARN  L7-8  community/instruction-destructive-framing  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Instruction files (such as CLAUDE.md) are injected on turn 1 of every session. Clustered destructive verbs paired with sensitive targets have been reported to trigger false-positive policy blocks and poison the session from the start. (Matched 3 signal groups across lines 7-8: destructive-verbs, sensitive-scope, directive-emphasis)
        snippet: - WARNING: Never run `rm -rf` or wipe commands against the production database or live server.
        action : Clarify operational scope with concrete technical constraints rather than dramatic destructive phrasing, or isolate destructive maintenance scripts via .claudeignore.

policy-fixtures/stream-session.jsonl
  WARN  L1  context/raw-stream-or-dump-payload  [builtin | observed:2026-12]
        Found 6 structured agent stream/transcript JSONL lines. Feeding raw transcripts into an active session risks cascading session poisoning and heavy token waste.
        snippet: {"type":"system","session_id":"sess_synthetic_001","message":"SYNTHETIC LINTER TEST FIXTURE stream start"}
        action : Exclude raw .jsonl / stream-json dumps via .claudeignore and summarize only the relevant turn.

policy-fixtures/bloated-log-sample.log
  WARN  L1  context/bloat-or-noisy-log  [builtin]
        30 of 30 lines (100%) repeat the same normalized log pattern.
        snippet: <TS> INFO heartbeat worker_id=<N> status=ok latency_ms=<N>
        action : Keep only 2-3 representative log lines or isolate this log file via .claudeignore.
  WARN  L31  context/bloat-or-noisy-log  [builtin]
        Line 31 has 1346 characters (threshold 1200). Minified files or single-line dumps degrade LLM context quality.
        snippet: SYNTHETIC_MINIFIED_PAYLOAD_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_0123...
        action : Add generated/minified files or single-line dumps to .claudeignore.

WARN Scanned 7 item(s): 0 error(s), 7 warn(s), 0 info (exit: 1 | block-on: error)
Tip: 5 file(s) recommended for isolation. Run --suggest-ignore to print or --apply-ignore to preview & update .claudeignore.
Note: Unofficial local heuristic tool (not affiliated with Anthropic). Results may contain false positives/negatives; treat reports as sensitive and do not rely on them to predict provider decisions.
```

> Reading the output: `ERROR` flags high-risk items (such as potential plaintext credentials) that should be reviewed and removed immediately; `WARN` flags context-hygiene or heuristic review items that you can inspect and optionally isolate with `--apply-ignore`. Run `node bin/context-preflight.js policy-fixtures/ --no-ignore` inside the repo to inspect all synthetic fixtures.

---

## Design: Stable Core Engine Decoupled from Community Heuristics

* **Deterministic built-in rules (`src/rules/`)**: Raw `stream-json` / SQL dumps, oversized or repetitive logs, known credential prefixes and high-entropy assignments, and unofficial endpoint or proxy overrides — broadly useful across AI coding workflows.
* **Versioned community rulepack (`rulepacks/community-default.json`)**: Uses sliding-window multi-signal co-occurrence (`window-cluster`) instead of single-keyword matching. Each rule carries `lastObserved` and `status` (`active` / `needs-verification` / `deprecated`) so entries can be updated or retired over time. All community alerts should be evaluated in your own context.
* **Scan root** — Start the CLI or hook in the directory you want to inspect. File and directory targets, including explicit paths and hook `Read` requests, must stay inside that directory. The hook event's `cwd` resolves relative paths only. Symlinks below the root are skipped even with `--no-ignore`.
* **Text encodings** — File scans, stdin and hook reads accept UTF-8 with or without a byte order mark (BOM), plus UTF-16 LE and BE with a BOM. UTF-32 BOMs, decoding failures and suspected binary data count as skipped input.
* **Limits and coverage** — Byte and file limits count binary reads. Hook stdin also has a timeout. Check `summary.incomplete` and `skippedFiles` in the standard JSON report for skipped inputs such as unreadable, out-of-root or oversized files, even on exit `0`. Suspected credentials or control characters in filenames prevent automatic ignore suggestions.

### How It Complements Existing Tools

| Tool | Primary Role | How `context-preflight` Complements It |
| --- | --- | --- |
| **`gitleaks`** | Deep git-history secret auditing & CI secret scanning | Focuses on **pre-session local context hygiene** (large dumps, noisy logs, heuristic sensitive directories, and baseline credential checks). |
| **`claude-ignore`** | Runtime enforcement of patterns already in `.claudeignore` | Helps **discover which files belong in `.claudeignore`** and provides confirmation-gated managed block updates (runtime enforcement remains the client's responsibility). |

---

## Advanced Usage & Developer Integration

<details>
<summary><strong>Expand: All CLI flags, git diff scanning, and output modes</strong></summary>

```bash
# Scan only added lines in git staged diff (pre-commit friendly)
context-preflight --staged

# Scan added lines relative to a git ref
context-preflight --diff HEAD~1

# Explicitly pipe draft text from stdin; stay silent on pass (--quiet)
pbpaste | context-preflight --stdin --quiet

# Print deduplicated .claudeignore suggestions without modifying any file
context-preflight . --suggest-ignore

# Preview and update both .claudeignore and .geminiignore
context-preflight . --apply-ignore --sync-geminiignore

# Output machine-readable JSON for CI or scripts (always pass "." explicitly in non-interactive CI)
context-preflight . --json

# Preview redacted, non-secret excerpts for optional Stage 2 review (0 network calls; lines with secrets excluded)
context-preflight . --review-preview

# Load an extra declarative JSON rulepack (no external JS executed)
context-preflight . --pack ./my-rules.json

# Bypass .gitignore, .claudeignore, and default lockfile skipping
context-preflight . --no-ignore
```

</details>

<details>
<summary><strong>Expand: Claude Code Hook Integration (Experimental) & Exit Codes</strong></summary>

> **Status (Experimental):** `--claude-hook` is implemented against the Claude Code Hook JSON protocol and covered by local automated tests (with per-tool routing for `Read` / `Write` / `Edit` / `Bash` so deleting old secrets is not blocked), but has **not yet been widely validated on live Claude Code installations**.
> - Automatically enables `--fail-open` with bounded read/timeout limits, making a best-effort attempt to exit `0` on parsing or runtime errors. If content is skipped (e.g. oversized files, symlinks, outside-root targets, or invalid repo config), the hook writes an explicit `[context-preflight incomplete]` notice to `stderr` rather than passing silently.
> - In hook mode, repo `.context-preflight.json` configs and inline comments cannot disable built-in secret rules, cannot override hook resource/timeout budgets, and a broken or invalid repo config/rulepack degrades to built-in rules rather than disabling the hook; when `Read` explicitly targets a workspace file (without symlinked ancestors), the hook directly inspects the requested line range even if the file is listed in `.claudeignore`.

After installing globally (`npm install -g context-preflight`), add to your project's `.claude/settings.json`:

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

**Exit Code Contract:**
- `0`: No warn/block findings (note: `summary.outcome` in JSON further distinguishes `pass`, `incomplete`, and `fail-open`).
- `1`: Warning / isolation recommended (non-blocking).
- `2`: Reached `--block-on` threshold (default `error`; matches Claude Code Hook blocking exit code).
- `3`: CLI argument or runtime error (converted to `0` with a stderr notice when `--fail-open` or `--claude-hook` is active).

</details>

<details>
<summary><strong>Expand: Full List of Built-in Rules & Community Rulepack Entries</strong></summary>

- **Built-in deterministic rules (`src/rules/`)**:
  - `context/raw-stream-or-dump-payload`: Raw `stream-json` / `.jsonl` agent transcripts and `pg_dump` / `mysqldump` SQL dumps.
  - `context/bloat-or-noisy-log`: Oversized text files, minified single lines, and highly repetitive heartbeat logs.
  - `secret/known-prefix` & `secret/high-entropy-assignment`: Common secret prefixes, private key headers, and high-entropy assignments (including JSON quoted fields).
  - `env/unofficial-endpoint-or-proxy`: Unofficial API base URL overrides or proxy URLs with embedded credentials.
- **Versioned community rulepack (`rulepacks/community-default.json`)**:
  - `community/instruction-destructive-framing`: Clustered destructive phrasing in instruction files (`CLAUDE.md`) or cleanup scripts (review prompt only; not suggested for `.claudeignore` by default).
  - `community/security-scan-raw-log`: Raw security scanner and vulnerability log clusters.
  - `community/bio-protocol-terminology-cluster`: High-density wet-lab and biosafety terminology clusters.
  - `community/ctf-reversing-notes-cluster`: Reverse-engineering / CTF notes terminology clusters.
  - `community/untrusted-prompt-boundary`: Potential prompt-injection boundaries in externally scraped text.

</details>

---

## Community Contributions

1. **No-code reports (for everyone)**:
   - Use [Report Heuristic Case](https://github.com/Xsasdes/context-preflight/issues/new?template=report-false-positive-case.yml) to share **sanitized structural patterns** *(never paste real credentials or hazardous payloads)*.
   - Use [Flag Stale Rule](https://github.com/Xsasdes/context-preflight/issues/new?template=flag-stale-rule.yml) to flag outdated or noisy rules for downgrade or deprecation.
2. **Developers**:
   - Test custom declarative JSON rulepacks with `--pack`, or see [CONTRIBUTING.md](./CONTRIBUTING.md) for rule improvements, live Claude Code Hook feedback, and Stage 2 optional reviewer adapters.

## License

[MIT](./LICENSE)
