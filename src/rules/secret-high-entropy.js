import { redactLine } from '../core/redact.js';

const ASSIGNMENT_RE =
  /\b([A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|auth[_-]?key|access[_-]?key)[A-Za-z0-9_.-]*)\s*[:=]\s*['"]?([A-Za-z0-9+/=_-]{24,128})['"]?/gi;

const PLACEHOLDER_RE = /(example|dummy|placeholder|synthetic|changeme|your[_-]?|xxxx+|000000|abcdef)/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PURE_HEX_RE = /^[0-9a-f]{32,64}$/i;

export function shannonEntropy(str) {
  const counts = new Map();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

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
      ASSIGNMENT_RE.lastIndex = 0;
      let match;
      while ((match = ASSIGNMENT_RE.exec(entry.text)) !== null) {
        const keyName = match[1];
        const candidate = match[2];
        if (PLACEHOLDER_RE.test(candidate) || UUID_RE.test(candidate) || PURE_HEX_RE.test(candidate)) {
          continue;
        }
        const hasLetter = /[A-Za-z]/.test(candidate);
        const hasDigit = /\d/.test(candidate);
        if (!hasLetter || !hasDigit) continue;

        const entropy = shannonEntropy(candidate);
        if (entropy < 3.85) continue;

        const valueStart = entry.text.indexOf(candidate, match.index);
        findings.push({
          ruleId: 'secret/high-entropy-assignment',
          category: 'secret',
          severity: 'error',
          source: 'builtin',
          status: 'active',
          lastObserved: null,
          title: `High-entropy value assigned to ${keyName}`,
          message: `Variable "${keyName}" contains a high-entropy token-like value (Shannon entropy ${entropy.toFixed(2)}).`,
          remediation: 'Verify whether this is a real credential. If so, move it out of tracked files and isolate via .claudeignore.',
          suggestIgnore: true,
          line: entry.line,
          snippet: redactLine(entry.text, [
            { start: valueStart, end: valueStart + candidate.length, raw: candidate }
          ])
        });
      }
    }
    return findings;
  }
};
