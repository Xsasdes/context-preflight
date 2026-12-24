import {
  computeShannonEntropy,
  findHighEntropyMatches,
  redactLine
} from '../core/redact.js';

export const shannonEntropy = computeShannonEntropy;

export default {
  id: 'secret/high-entropy-assignment',
  category: 'secret',
  severity: 'error',
  source: 'builtin',
  title: 'High-entropy secret assignment detected',
  remediation: 'Move credentials to untracked .env files and keep them out of LLM context via .claudeignore.',
  suggestIgnore: true,
  check(doc) {
    const findings = [];
    for (const entry of doc.entries) {
      const matches = findHighEntropyMatches(entry.text);
      for (const m of matches) {
        findings.push({
          ruleId: 'secret/high-entropy-assignment',
          category: 'secret',
          severity: 'error',
          source: 'builtin',
          status: 'active',
          lastObserved: null,
          title: `High-entropy value assigned to ${m.keyName}`,
          message: `Variable "${m.keyName}" contains a high-entropy token-like value (Shannon entropy ${m.entropy.toFixed(2)}).`,
          remediation:
            'Verify whether this is a real credential. If so, move it out of tracked files and isolate via .claudeignore.',
          suggestIgnore: true,
          line: entry.line,
          snippet: redactLine(entry.text, [{ start: m.start, end: m.end, raw: m.raw, kind: 'secret' }])
        });
      }
    }
    return findings;
  }
};
