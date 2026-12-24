import { redactLine } from '../core/redact.js';

const DEFAULT_MAX_BYTES = 200 * 1024;
const DEFAULT_MAX_LINE_LENGTH = 1200;
const MIN_REPETITIVE_LINES = 25;

function normalizeLogLine(line) {
  return line
    .trim()
    .replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?/g, '<TS>')
    .replace(/\b0x[0-9a-f]+\b/gi, '<HEX>')
    .replace(/\b\d+\b/g, '<N>');
}

export default {
  id: 'context/bloat-or-noisy-log',
  category: 'context',
  severity: 'warn',
  source: 'builtin',
  title: 'Oversized file, minified line, or repetitive raw log dump',
  remediation: 'Add generated bundles and raw log files to .claudeignore to prevent context bloat and wasted token quota.',
  suggestIgnore: true,
  check(doc, ctx) {
    const findings = [];
    const maxBytes = ctx.config?.maxFileBytes ?? DEFAULT_MAX_BYTES;
    const maxLineLength = ctx.config?.maxLineLength ?? DEFAULT_MAX_LINE_LENGTH;

    if (doc.byteSize && doc.byteSize > maxBytes) {
      findings.push({
        ruleId: 'context/bloat-or-noisy-log',
        category: 'context',
        severity: 'warn',
        source: 'builtin',
        status: 'active',
        lastObserved: null,
        title: 'Oversized text file for LLM context',
        message: `File size is ${(doc.byteSize / 1024).toFixed(1)} KB (threshold ${(maxBytes / 1024).toFixed(0)} KB). Large raw files quickly consume agent context windows.`,
        remediation: 'Exclude large logs, lockfiles, or data dumps via .claudeignore.',
        suggestIgnore: true,
        line: 1,
        snippet: `[file size: ${(doc.byteSize / 1024).toFixed(1)} KB]`
      });
    }

    const longEntry = doc.entries.find((e) => e.text.length > maxLineLength);
    if (longEntry) {
      findings.push({
        ruleId: 'context/bloat-or-noisy-log',
        category: 'context',
        severity: 'warn',
        source: 'builtin',
        status: 'active',
        lastObserved: null,
        title: 'Extremely long single line (minified bundle or raw dump)',
        message: `Line ${longEntry.line} has ${longEntry.text.length} characters (threshold ${maxLineLength}). Minified files or single-line dumps degrade LLM context quality.`,
        remediation: 'Add generated/minified files or single-line dumps to .claudeignore.',
        suggestIgnore: true,
        line: longEntry.line,
        snippet: redactLine(longEntry.text, [], 100)
      });
    }

    if (doc.entries.length >= MIN_REPETITIVE_LINES) {
      // Skip overly long lines to avoid running expensive global normalization regexes on huge lines
      const nonEmpty = doc.entries.filter(
        (e) => e.text.length <= maxLineLength && e.text.trim().length > 12
      );
      if (nonEmpty.length >= MIN_REPETITIVE_LINES) {
        const freq = new Map();
        for (const e of nonEmpty) {
          const norm = normalizeLogLine(e.text);
          freq.set(norm, (freq.get(norm) ?? 0) + 1);
        }
        let maxCount = 0;
        let topPattern = '';
        for (const [pat, count] of freq.entries()) {
          if (count > maxCount) {
            maxCount = count;
            topPattern = pat;
          }
        }
        const ratio = maxCount / nonEmpty.length;
        if (maxCount >= 20 && ratio >= 0.65) {
          findings.push({
            ruleId: 'context/bloat-or-noisy-log',
            category: 'context',
            severity: 'warn',
            source: 'builtin',
            status: 'active',
            lastObserved: null,
            title: 'Highly repetitive log dump detected',
            message: `${maxCount} of ${nonEmpty.length} lines (${Math.round(ratio * 100)}%) repeat the same normalized log pattern.`,
            remediation: 'Keep only 2-3 representative log lines or isolate this log file via .claudeignore.',
            suggestIgnore: true,
            line: nonEmpty[0].line,
            snippet: redactLine(topPattern, [], 120)
          });
        }
      }
    }

    return findings;
  }
};
