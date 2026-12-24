# context-preflight

**A local-first preflight check before you share code, logs, or long drafts with Claude & LLM agents.**  
Catch false-positive triggers, bloated raw dumps, and leaked secrets locally — and generate clean `.claudeignore` rules before a single bad file poisons your entire session.

[English](./README.md) | [简体中文](./README.zh-CN.md)

> **Disclaimer & Compliance Boundary:** `context-preflight` is an unofficial, independent open-source community tool and is **not affiliated with Anthropic** or any other model provider. Stage 1 runs **100% locally with zero third-party dependencies and zero network calls**. It exists strictly for **context hygiene, secret leak prevention, and `.claudeignore` isolation** — it never provides wording evasion, obfuscation, jailbreaks, or fabricated "ban probability" scores, and it cannot guarantee provider behavior.

---

## 3 Headaches It Helps Prevent

1. **Mid-session refusals that ruin the whole chat (Session Poisoning)**  
   A single noisy file entering context — like overly dramatic cleanup warnings in `CLAUDE.md`, raw security scanner logs, wet-lab reading notes, or untrusted scraped text — can trigger automated safety-classifier false positives and derail follow-up turns. Catch and isolate them first.
2. **Dirty files burning through your token quota**  
   Automatically flags oversized text files, minified single lines, repetitive heartbeat logs, raw `stream-json` agent transcripts, and SQL database dumps. *(14 common package lockfiles such as `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock` are skipped by default to avoid noise.)*
3. **Accidental secret or custom proxy leaks**  
   Catches known API key prefixes, private key headers, high-entropy assignments, and unofficial relay endpoint overrides — always redacted so raw secrets are never echoed back to your terminal.

---

## 30-Second Quick Start (3 Everyday Commands)

Requires **Node.js 20+** (pure ESM, zero dependencies).  
*(Note: `v0.1.0` is an early open-source release not yet published to npm — install locally from source below.)*

### Step 1: Install locally
```bash
git clone https://github.com/Xsasdes/context-preflight.git
cd context-preflight
npm install -g .
```
*(Or run without installing globally: `node bin/context-preflight.js .`)*

### Step 2: Run one command for your workflow

```bash
# 1) Before pasting a long draft into Claude web/desktop: check your clipboard
context-preflight --clipboard

# 2) Before letting an agent read your repo: scan the current folder
context-preflight .

# 3) Isolate noisy/risky files transparently: preview exact .claudeignore changes, write only after you type y
context-preflight . --apply-ignore
```

### Example Output (from Isolated Synthetic Fixtures)

```text
policy-fixtures/instruction-sample/CLAUDE.md
  WARN  L7-8  community/instruction-destructive-framing  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Instruction files (such as CLAUDE.md) are injected on turn 1 of every session. Clustered destructive verbs paired with sensitive targets have been reported to trigger false-positive policy blocks and poison the session from the start.
        snippet: - WARNING: Never run `rm -rf` or wipe commands against the production database or live server.
        action : Isolate destructive maintenance scripts via .claudeignore, or clarify operational scope with concrete technical constraints rather than dramatic destructive phrasing.

policy-fixtures/stream-session.jsonl
  WARN  L1  context/raw-stream-or-dump-payload  [builtin | observed:2026-12]
        Found 6 structured agent stream/transcript JSONL lines. Feeding raw transcripts into an active session risks cascading session poisoning and heavy token waste.
        snippet: {"type":"system","session_id":"sess_synthetic_001","message":"SYNTHETIC LINTER TEST FIXTURE stream start"}
        action : Exclude raw .jsonl / stream-json dumps via .claudeignore and summarize only the relevant turn.

policy-fixtures/bloated-log-sample.log
  WARN  L1  context/bloat-or-noisy-log  [builtin]
        30 of 31 lines (97%) repeat the same normalized log pattern.
        snippet: <TS> INFO heartbeat worker_id=<N> status=ok latency_ms=<N>
        action : Keep only 2-3 representative log lines or isolate this log file via .claudeignore.

WARN Scanned 7 item(s): 0 error(s), 7 warn(s), 0 info (exit: 1 | block-on: error)
Tip: 6 file(s) recommended for isolation. Run --suggest-ignore to print or --apply-ignore to preview & update .claudeignore.
```

> Reading the output: `ERROR` flags high-risk items (such as live credentials) that should be removed immediately; `WARN` flags false-positive or context-bloat risks you can isolate with `--apply-ignore`. Run `node bin/context-preflight.js policy-fixtures/ --no-ignore` inside the repo to see the full fixture report.

---

## Why Not Just Keyword Matching?

Provider safety classifiers are opaque and change without notice. Hardcoded keyword lists create endless false positives and go stale fast. `context-preflight` separates its **stable engine** from its **versioned community rulepack**:

* **Deterministic core rules (`src/rules/`)**: Raw `stream-json`/SQL dumps, oversized or repetitive logs, redacted secret patterns, and proxy overrides — always useful regardless of provider changes.
* **Versioned community rulepack (`rulepacks/community-default.json`)**: Uses multi-signal sliding-window clusters (`window-cluster`) instead of single keywords. Every entry carries `lastObserved` and `status` (`active` / `needs-verification` / `deprecated`) so stale rules can be retired cleanly without rewriting the CLI.
* **Zero black boxes**: `--apply-ignore` (and optional `--sync-geminiignore`) previews the exact managed comment block before writing; `--review-preview` shows the exact redacted, non-secret excerpts prepared for the optional Stage 2 semantic reviewer (`0` network calls in Stage 1).

### How It Complements Existing Tools

| Tool | Primary Role | How `context-preflight` Complements It |
| --- | --- | --- |
| **`gitleaks`** | Deep git-history secret auditing & CI secret scanning | Focuses on **pre-session LLM context hygiene** (classifier false-positive clusters, `stream-json` / SQL dumps, `CLAUDE.md` framing, noisy logs) alongside fast local secret redaction. |
| **`claude-ignore`** | Runtime enforcement of patterns already in `.claudeignore` | Acts as the **discovery & linting layer** that finds *which* files belong in `.claudeignore` and safely previews/updates managed ignore blocks. |

---

## Advanced Usage & Developer Integration

<details>
<summary><strong>Expand: All CLI flags, git diff scanning, and output modes</strong></summary>

```bash
# Scan only added lines in git staged diff (pre-commit friendly)
context-preflight --staged

# Scan added lines relative to a git ref
context-preflight --diff HEAD~1

# Pipe draft text from stdin; stay silent on pass (--quiet)
pbpaste | context-preflight --stdin --quiet

# Print deduplicated .claudeignore suggestions without modifying any file
context-preflight . --suggest-ignore

# Preview and update both .claudeignore and .geminiignore
context-preflight . --apply-ignore --sync-geminiignore

# Output machine-readable JSON for CI or scripts
context-preflight . --json

# Preview redacted, non-secret excerpts for optional Stage 2 review (0 network calls)
context-preflight . --review-preview

# Load an extra declarative JSON rulepack (no external JS executed)
context-preflight . --pack ./my-rules.json

# Bypass .gitignore, .claudeignore, and default lockfile skipping
context-preflight . --no-ignore
```

</details>

<details>
<summary><strong>Expand: Claude Code Hook Integration (Experimental) & Exit Codes</strong></summary>

> **Status (Experimental):** `--claude-hook` is implemented against the Claude Code Hook JSON protocol and covered by automated tests, but has **not yet been widely battle-tested on live Claude Code installations**. It automatically enforces `--fail-open` (any parsing or runtime error writes a warning to `stderr` and exits `0`, so it never freezes a live session). Real-world feedback and PRs from Claude Code users are very welcome.

After installing globally (`npm install -g .`), add to your project's `.claude/settings.json`:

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

**Exit Code Contract (aligned with Claude Code Hook native semantics):**
- `0`: Pass (no warn/block findings).
- `1`: Warning / isolation recommended (non-blocking).
- `2`: High-risk block (reached `--block-on`, default `error`; blocks Claude Code Hooks natively).
- `3`: CLI argument or runtime error (converted to `0` automatically when `--fail-open` or `--claude-hook` is active).

</details>

<details>
<summary><strong>Expand: Full List of Built-in Rules & Community Rulepack Entries</strong></summary>

- **Built-in deterministic rules (`src/rules/`)**:
  - `context/raw-stream-or-dump-payload`: Raw `stream-json` / `.jsonl` agent transcripts and `pg_dump` / `mysqldump` SQL dumps.
  - `context/bloat-or-noisy-log`: Oversized files, minified single lines, and highly repetitive log dumps.
  - `secret/known-prefix` & `secret/high-entropy-assignment`: Redacted detection of leaked API keys, tokens, private keys, and high-entropy assignments.
  - `env/unofficial-endpoint-or-proxy`: Unofficial API base URL overrides or proxy URLs with embedded credentials.
- **Versioned community rulepack (`rulepacks/community-default.json`)**:
  - `community/instruction-destructive-framing`
  - `community/security-scan-raw-log`
  - `community/bio-protocol-terminology-cluster`
  - `community/ctf-reversing-notes-cluster`
  - `community/untrusted-prompt-boundary`

</details>

---

## Dual-Track Community Contributions

Because platform safety heuristics evolve silently, community feedback keeps the rulepack accurate:

1. **No-code reports (for everyone)**:
   - Hit a new false positive or session interruption? Submit sanitized structural patterns via [Report False Positive / Session Poisoning Case](https://github.com/Xsasdes/context-preflight/issues/new?template=report-false-positive-case.yml) *(never paste real secrets or hazardous payloads)*.
   - Noticed a rule is outdated or noisy? Use [Flag Stale Rule](https://github.com/Xsasdes/context-preflight/issues/new?template=flag-stale-rule.yml) so we can mark it `needs-verification` or `deprecated`.
2. **Developer contributions**:
   - Test custom JSON rulepacks with `--pack`, or see [CONTRIBUTING.md](./CONTRIBUTING.md) for rule PRs, live Claude Code Hook reports, and Stage 2 local Ollama / BYO-API reviewer adapters.

## License

[MIT](./LICENSE)
