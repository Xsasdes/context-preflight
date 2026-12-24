import { findKnownSecretMatches, redactLine } from '../core/redact.js';

export default {
  id: 'secret/known-prefix',
  category: 'secret',
  severity: 'error',
  source: 'builtin',
  title: 'Known credential or private key pattern detected',
  remediation:
    'Remove the secret from shared context, rotate it if exposed, and exclude secret files via .claudeignore and .gitignore.',
  suggestIgnore: true,
  check(doc) {
    const findings = [];
    for (const entry of doc.entries) {
      const matches = findKnownSecretMatches(entry.text);
      const seenNames = new Set();
      for (const m of matches) {
        if (seenNames.has(m.name)) continue;
        seenNames.add(m.name);
        findings.push({
          ruleId: 'secret/known-prefix',
          category: 'secret',
          severity: 'error',
          source: 'builtin',
          status: 'active',
          lastObserved: null,
          title: `${m.name} detected`,
          message: `Found a high-confidence ${m.name} pattern. Never expose live credentials to LLM context or git history.`,
          remediation: 'Remove or rotate this credential and exclude local env/key files via .claudeignore.',
          suggestIgnore: true,
          line: entry.line,
          snippet: redactLine(entry.text, [{ start: m.start, end: m.end, raw: m.raw, kind: m.kind }])
        });
      }
    }
    return findings;
  }
};
