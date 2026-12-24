import { redactLine } from '../core/redact.js';

const PLACEHOLDER_RE = /(example|dummy|placeholder|synthetic|your[_-]?key|changeme|xxxx+|000000|test[_-]?key)/i;

const PATTERNS = [
  { name: 'Anthropic API Key', regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: 'OpenAI API Key', regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b/g },
  { name: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { name: 'GitHub Fine-Grained PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{24,}\b/g },
  { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g },
  { name: 'Private Key Header', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g }
];

export default {
  id: 'secret/known-prefix',
  category: 'secret',
  severity: 'error',
  source: 'builtin',
  title: 'Known credential or private key pattern detected',
  remediation: 'Remove the secret from shared context, rotate it if exposed, and exclude secret files via .claudeignore and .gitignore.',
  suggestIgnore: true,
  check(doc) {
    const findings = [];
    for (const entry of doc.entries) {
      for (const spec of PATTERNS) {
        spec.regex.lastIndex = 0;
        let match;
        while ((match = spec.regex.exec(entry.text)) !== null) {
          const raw = match[0];
          if (!raw.includes('PRIVATE KEY') && PLACEHOLDER_RE.test(raw)) {
            continue;
          }
          findings.push({
            ruleId: 'secret/known-prefix',
            category: 'secret',
            severity: 'error',
            source: 'builtin',
            status: 'active',
            lastObserved: null,
            title: `${spec.name} detected`,
            message: `Found a high-confidence ${spec.name} pattern. Never expose live credentials to LLM context or git history.`,
            remediation: 'Remove or rotate this credential and exclude local env/key files via .claudeignore.',
            suggestIgnore: true,
            line: entry.line,
            snippet: redactLine(entry.text, [
              { start: match.index, end: match.index + raw.length, raw }
            ])
          });
          break;
        }
      }
    }
    return findings;
  }
};
