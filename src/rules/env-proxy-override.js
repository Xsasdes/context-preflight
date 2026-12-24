import { findUrlCredentialMatches, redactValue } from '../core/redact.js';

const ENDPOINT_ASSIGN_RE =
  /\b(ANTHROPIC_BASE_URL|OPENAI_BASE_URL|CLAUDE_API_BASE|HTTPS_PROXY|HTTP_PROXY|ALL_PROXY)\s*[:=]\s*['"]?(https?:\/\/[^\s'"#<>`]+)['"]?/gi;

const ALLOWED_HOSTS = new Set([
  'api.anthropic.com',
  'api.openai.com',
  'localhost',
  '127.0.0.1',
  '[::1]',
  'example.com',
  'api.example.com'
]);

export default {
  id: 'env/unofficial-endpoint-or-proxy',
  category: 'env',
  severity: 'warn',
  source: 'builtin',
  title: 'Unofficial API base URL override or proxy configuration',
  remediation:
    'Keep personal proxy/relay endpoints in untracked local configs and verify whether third-party relays comply with your provider policy.',
  suggestIgnore: true,
  check(doc) {
    const findings = [];
    for (const entry of doc.entries) {
      const credentials = findUrlCredentialMatches(entry.text);
      let nextCredential = 0;
      let standalone = false;

      ENDPOINT_ASSIGN_RE.lastIndex = 0;
      let match;
      while ((match = ENDPOINT_ASSIGN_RE.exec(entry.text)) !== null) {
        const envKey = match[1];
        const rawUrl = match[2];
        const end = match.index + match[0].length;
        // 两组匹配均按原文顺序产生，每个凭据只处理一次。
        let hasCredentials = false;
        while (nextCredential < credentials.length && credentials[nextCredential].start < end) {
          if (credentials[nextCredential].start < match.index) standalone = true;
          else hasCredentials = true;
          nextCredential++;
        }

        let parsed = null;
        try {
          parsed = new URL(rawUrl);
        } catch {
          // URL may still contain credentials detected by findUrlCredentialMatches
        }

        // 解析器识别出认证信息但无法可靠定位时，也绝不输出原始行。
        const hasEmbeddedCreds = hasCredentials || Boolean(parsed && (parsed.username || parsed.password));
        const isProxyVar = envKey.toUpperCase().includes('PROXY');
        const isAllowedHost = parsed ? ALLOWED_HOSTS.has(parsed.hostname.toLowerCase()) : false;

        if (hasEmbeddedCreds) {
          findings.push({
            ruleId: 'env/unofficial-endpoint-or-proxy',
            category: 'secret',
            severity: 'error',
            source: 'builtin',
            status: 'active',
            lastObserved: null,
            title: `Embedded credentials in ${envKey}`,
            message: `${envKey} contains inline URL credentials. Avoid committing or sharing authenticated proxy URLs.`,
            remediation: 'Remove inline proxy credentials and ignore local environment files via .claudeignore.',
            suggestIgnore: true,
            line: entry.line,
            snippet: hasCredentials ? redactValue(null, 'url-credentials') : '[REDACTED]'
          });
        } else if (parsed && !isProxyVar && !isAllowedHost) {
          findings.push({
            ruleId: 'env/unofficial-endpoint-or-proxy',
            category: 'env',
            severity: 'warn',
            source: 'builtin',
            status: 'active',
            lastObserved: null,
            title: `Non-official endpoint override in ${envKey}`,
            message: `${envKey} points to "${parsed.hostname}". Third-party relay endpoints may cause unexpected policy enforcement, quota issues, or unintended secret exposure.`,
            remediation:
              'Verify this endpoint is intentional and keep local overrides out of shared repositories via .claudeignore.',
            suggestIgnore: true,
            line: entry.line,
            // Format without "=" so pasted CLI snippets in docs do not self-trigger this rule
            snippet: `${envKey} -> ${parsed.origin}`
          });
        }
      }

      // Also catch standalone URLs with inline credentials (e.g. empty username, username-only, or user:pass)
      if (standalone || nextCredential < credentials.length) {
        findings.push({
          ruleId: 'env/unofficial-endpoint-or-proxy',
          category: 'secret',
          severity: 'error',
          source: 'builtin',
          status: 'active',
          lastObserved: null,
          title: 'Embedded URL credentials detected',
          message: 'Found a URL containing inline authentication credentials. Avoid exposing authenticated URLs in shared context.',
          remediation: 'Remove inline URL credentials and isolate local configuration files via .claudeignore.',
          suggestIgnore: true,
          line: entry.line,
          snippet: redactValue(null, 'url-credentials')
        });
      }
    }
    return findings;
  }
};
