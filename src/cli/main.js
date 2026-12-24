import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import { createScanSession, loadProjectConfig, scanDocuments } from '../core/engine.js';
import { buildIgnoreUpdatePreview, writeIgnoreUpdate } from '../core/ignore.js';
import { sanitizeDisplayText } from '../core/redact.js';
import { buildReviewPayload } from '../core/reviewer.js';
import {
  DEFAULT_HOOK_TIMEOUT_MS,
  DEFAULT_MAX_STDIN_BYTES,
  collectGitDiffDocuments,
  readClipboardDocument,
  readStdinDocument,
  readStdinRaw,
  walkFilesAndScan
} from './sources.js';
import { formatHookFeedback, parseClaudeHookPayload } from './hook.js';
import { formatPrettyReport, formatSuggestIgnore } from './format.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_PATH = path.resolve(__dirname, '../../package.json');

function getVersion() {
  try {
    return JSON.parse(fs.readFileSync(PKG_PATH, 'utf8')).version;
  } catch {
    return '0.1.0';
  }
}

export const HELP_TEXT = `context-preflight — Local CLI for detecting potential credential leaks, oversized logs, and unrelated files before sharing context with AI coding assistants.
Unofficial community tool (not affiliated with Anthropic). Runs locally with zero network calls in Stage 1.

USAGE
  context-preflight [paths...] [options]

INPUT SOURCES
  [paths...]               Scan files or directories (defaults to current directory ".")
  --staged                 Scan added lines in git staged diff (pre-commit friendly)
  --diff <ref>             Scan added lines against a git ref (e.g. HEAD~1)
  --stdin                  Read draft text from standard input (explicit --stdin or "-" required)
  --clipboard              Read draft text from system clipboard
  --claude-hook            Experimental Claude Code Hook mode (UserPromptSubmit / PreToolUse JSON on stdin; auto --fail-open)

TRANSPARENT OUTPUT & ISOLATION
  --json                   Output machine-readable JSON report
  -q, --quiet              Silent pass on exit 0; print only actionable warnings/blocks
  --block-on <level>       Exit code 2 threshold: error (default), warn, info, none
  --fail-open              On CLI/runtime errors, warn on stderr and exit 0 (best-effort fail-open with bounded limits/timeouts)
  --suggest-ignore         Print deduplicated .claudeignore suggestions without editing files
  --apply-ignore           Preview exact .claudeignore changes and write only after confirmation
  --sync-geminiignore      With --apply-ignore, also preview & update .geminiignore
  -y, --yes                Confirm --apply-ignore without interactive prompt (for scripts)
  --review-preview         Preview exact redacted excerpts for optional Layer 2 semantic review (0 network calls)

RULES & CONFIG
  --pack <file>            Load an additional versioned JSON rulepack (repeatable)
  --config <file>          Path to .context-preflight.json config
  --no-ignore              Do not apply .gitignore / .claudeignore / .context-preflightignore
  --include-deprecated     Include deprecated community rulepack cases
  -h, --help               Show this help text
  -v, --version            Show version

EXIT CODES (Claude Code Hook compatible)
  0  Pass (no warn/block findings)
  1  Warning / isolation recommended (non-blocking)
  2  High-risk block (reached --block-on threshold; blocks Claude Code Hooks natively)
  3  Tool argument or runtime error (returns 0 instead if --fail-open is enabled)
`;

async function confirmPrompt(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await rl.question(question);
    return /^y(?:es)?$/i.test(answer.trim());
  } finally {
    rl.close();
  }
}

function formatSafeError(e) {
  if (e && typeof e === 'object' && typeof e.code === 'string' && typeof e.path === 'string') {
    return `Filesystem error (${e.code}) on ${sanitizeDisplayText(path.basename(e.path), 160)}.`;
  }
  return sanitizeDisplayText(e?.message || 'Unexpected error.', 300);
}

export async function runCli(argv, io = {}) {
  const out = io.stdout ?? process.stdout;
  const err = io.stderr ?? process.stderr;
  const cwd = io.cwd ?? process.cwd();

  const rawFailOpenHint = argv.includes('--fail-open') || argv.includes('--claude-hook');

  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        staged: { type: 'boolean', default: false },
        diff: { type: 'string' },
        stdin: { type: 'boolean', default: false },
        clipboard: { type: 'boolean', default: false },
        'claude-hook': { type: 'boolean', default: false },
        'fail-open': { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
        quiet: { type: 'boolean', short: 'q', default: false },
        'block-on': { type: 'string', default: 'error' },
        'suggest-ignore': { type: 'boolean', default: false },
        'apply-ignore': { type: 'boolean', default: false },
        'sync-geminiignore': { type: 'boolean', default: false },
        yes: { type: 'boolean', short: 'y', default: false },
        'no-ignore': { type: 'boolean', default: false },
        pack: { type: 'string', multiple: true },
        config: { type: 'string' },
        'review-preview': { type: 'boolean', default: false },
        'include-deprecated': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false }
      }
    });
  } catch (e) {
    err.write(`Error: ${sanitizeDisplayText(e.message, 200)}\nRun "context-preflight --help" for usage.\n`);
    return rawFailOpenHint ? 0 : 3;
  }

  const opts = parsed.values;
  const positionals = parsed.positionals;
  const failOpen = opts['fail-open'] || opts['claude-hook'];

  if (opts.help) {
    out.write(HELP_TEXT);
    return 0;
  }
  if (opts.version) {
    out.write(`${getVersion()}\n`);
    return 0;
  }

  const blockOn = opts['block-on'];
  if (!['error', 'warn', 'info', 'none'].includes(blockOn)) {
    err.write(`Error: Invalid --block-on value "${sanitizeDisplayText(blockOn, 40)}". Expected error | warn | info | none.\n`);
    return failOpen ? 0 : 3;
  }

  // Reject incompatible flag combinations with --claude-hook
  if (opts['claude-hook']) {
    const incompatible =
      opts['apply-ignore'] ||
      opts['suggest-ignore'] ||
      opts['sync-geminiignore'] ||
      opts['review-preview'] ||
      opts.staged ||
      Boolean(opts.diff) ||
      opts.clipboard ||
      opts.json;
    if (incompatible) {
      err.write(
        '[context-preflight fail-open] Incompatible flags combined with --claude-hook; failing open.\n'
      );
      return 0;
    }
  }

  try {
    const loadedCfg = loadProjectConfig(cwd, opts.config);
    const configData = loadedCfg.config;

    if (opts['claude-hook']) {
      const hookTimeoutMs = io.hookTimeoutMs ?? configData.hookTimeoutMs ?? DEFAULT_HOOK_TIMEOUT_MS;
      const stdinRes = await readStdinRaw(io.stdin ?? process.stdin, {
        maxBytes: configData.maxStdinBytes ?? DEFAULT_MAX_STDIN_BYTES,
        timeoutMs: hookTimeoutMs
      });

      if (stdinRes.timedOut) {
        err.write('[context-preflight fail-open] Timed out reading hook stdin; failing open.\n');
        return 0;
      }
      if (stdinRes.exceeded) {
        err.write('[context-preflight fail-open] Hook stdin exceeded size limit; failing open.\n');
        return 0;
      }

      const hookParsed = parseClaudeHookPayload(stdinRes.text, cwd, {
        maxReadBytes: configData.maxReadBytes
      });
      if (hookParsed.warning) {
        err.write(`[context-preflight fail-open] ${hookParsed.warning}\n`);
      }
      const documents = hookParsed.documents;
      if (documents.length === 0) return 0;

      const report = scanDocuments(documents, {
        config: configData,
        extraPacks: opts.pack ?? [],
        includeDeprecated: opts['include-deprecated'],
        blockOn,
        enforceBuiltinSecrets: true,
        rootDir: cwd
      });

      const feedback = formatHookFeedback(report);
      if (feedback) err.write(`${feedback}\n`);
      return report.summary.exitCode;
    }

    const useStdin =
      opts.stdin || (positionals.length === 1 && positionals[0] === '-');

    let report;
    if (useStdin) {
      const documents = await readStdinDocument(io.stdin ?? process.stdin, {
        maxBytes: configData.maxStdinBytes ?? DEFAULT_MAX_STDIN_BYTES
      });
      report = scanDocuments(documents, {
        config: configData,
        extraPacks: opts.pack ?? [],
        includeDeprecated: opts['include-deprecated'],
        blockOn,
        rootDir: cwd
      });
    } else if (opts.clipboard) {
      const documents = readClipboardDocument();
      report = scanDocuments(documents, {
        config: configData,
        extraPacks: opts.pack ?? [],
        includeDeprecated: opts['include-deprecated'],
        blockOn,
        rootDir: cwd
      });
    } else if (opts.staged) {
      const documents = collectGitDiffDocuments({ cwd, staged: true });
      report = scanDocuments(documents, {
        config: configData,
        extraPacks: opts.pack ?? [],
        includeDeprecated: opts['include-deprecated'],
        blockOn,
        rootDir: cwd
      });
    } else if (opts.diff) {
      const documents = collectGitDiffDocuments({ cwd, staged: false, diffRef: opts.diff });
      report = scanDocuments(documents, {
        config: configData,
        extraPacks: opts.pack ?? [],
        includeDeprecated: opts['include-deprecated'],
        blockOn,
        rootDir: cwd
      });
    } else {
      const session = createScanSession({
        config: configData,
        extraPacks: opts.pack ?? [],
        includeDeprecated: opts['include-deprecated'],
        blockOn,
        rootDir: cwd
      });
      const walkStats = walkFilesAndScan(
        positionals,
        {
          cwd,
          respectIgnore: !opts['no-ignore'],
          extraIgnore: configData.ignore ?? [],
          maxReadBytes: configData.maxReadBytes,
          maxTotalBytes: configData.maxTotalBytes,
          maxFiles: configData.maxFiles
        },
        (doc) => session.scanDocument(doc)
      );
      report = session.finalize({
        skippedFiles: walkStats.skippedFiles,
        incomplete: walkStats.incomplete
      });
    }

    if (opts['review-preview']) {
      const payload = buildReviewPayload(report.findings);
      if (opts.json) {
        out.write(`${JSON.stringify(payload, null, 2)}\n`);
      } else {
        out.write(
          `[Layer 2 Review Preview — 0 network calls made]\n` +
            `Candidates: ${payload.candidateCount} | Deterministic secrets excluded: ${payload.secretsExcluded} | Est. tokens: ~${payload.estimatedTokens}\n`
        );
        for (const item of payload.candidates) {
          out.write(`  - ${item.file}:L${item.line} (${item.ruleId}) => ${item.redactedSnippet}\n`);
        }
        if (payload.candidateCount === 0) {
          out.write('  (No ambiguous non-secret findings to send for semantic review.)\n');
        }
      }
      return report.summary.exitCode;
    }

    if (opts['suggest-ignore']) {
      out.write(`${formatSuggestIgnore(report)}\n`);
      return report.summary.exitCode;
    }

    if (opts['apply-ignore']) {
      if (report.ignoreSuggestions.length === 0) {
        out.write('No isolatable file suggestions found. Nothing to update.\n');
        return report.summary.exitCode;
      }

      const targets = [path.join(cwd, '.claudeignore')];
      if (opts['sync-geminiignore']) {
        targets.push(path.join(cwd, '.geminiignore'));
      }

      const previews = targets.map((t) =>
        buildIgnoreUpdatePreview(cwd, t, report.ignoreSuggestions)
      );
      for (const p of previews) {
        out.write(`\n--- Planned update for ${path.basename(p.targetFilePath)} ---\n`);
        out.write(`New entries to add: ${p.toAdd.length} | Already present: ${p.alreadyPresent.length}\n`);
        out.write(`${p.managedBlock}\n`);
      }

      const hasChanges = previews.some((p) => p.toAdd.length > 0 || !p.existed);
      if (!hasChanges) {
        out.write('\nAll suggested paths are already ignored. No files modified.\n');
        return report.summary.exitCode;
      }

      let approved = opts.yes;
      if (!approved) {
        if (!process.stdin.isTTY) {
          err.write(
            '\nRefusing to modify ignore files without confirmation in non-interactive mode. Review the preview above and re-run with --yes if you approve.\n'
          );
          return failOpen ? 0 : 3;
        }
        approved = await confirmPrompt('\nApply these visible ignore updates? [y/N] ');
      }

      if (approved) {
        for (const p of previews) {
          writeIgnoreUpdate(p);
          out.write(`Updated ${path.basename(p.targetFilePath)}\n`);
        }
      } else {
        out.write('Cancelled. No files were modified.\n');
      }
      return report.summary.exitCode;
    }

    if (opts.json) {
      out.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      const useColor = Boolean(out.isTTY) && !process.env.NO_COLOR;
      const rendered = formatPrettyReport(report, { useColor, quiet: opts.quiet });
      if (rendered) {
        out.write(`${rendered}\n`);
      }
    }

    return report.summary.exitCode;
  } catch (e) {
    const safeMsg = formatSafeError(e);
    if (failOpen) {
      err.write(`[context-preflight fail-open] ${safeMsg}\n`);
      return 0;
    }
    err.write(`Error: ${safeMsg}\n`);
    return 3;
  }
}
