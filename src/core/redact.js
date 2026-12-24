/**
 * Unified credential detection, redaction, and display sanitization core.
 * Raw credentials and sensitive fragments are never preserved in terminal, JSON, hook, or preview output.
 */

export const KNOWN_SECRET_PLACEHOLDER_RE =
  /(example|dummy|placeholder|synthetic|your[_-]?key|changeme|xxxx+|000000|test[_-]?key)/i;

export const KNOWN_SECRET_PATTERNS = [
  { name: 'Anthropic API Key', kind: 'secret', regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: 'OpenAI API Key', kind: 'secret', regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b/g },
  { name: 'GitHub Token', kind: 'secret', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { name: 'GitHub Fine-Grained PAT', kind: 'secret', regex: /\bgithub_pat_[A-Za-z0-9_]{24,}\b/g },
  { name: 'AWS Access Key ID', kind: 'secret', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Google API Key', kind: 'secret', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'Slack Token', kind: 'secret', regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g },
  {
    name: 'Private Key Header',
    kind: 'private-key',
    isPrivateKey: true,
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g
  }
];

const URL_CANDIDATE_RE = /(https?:\/\/)((?:(?!https?:\/\/)[^\s'"`<>()[\]{},;])+)/gi;
const URL_CRED_FALLBACK_RE = /(https?:\/\/)([^@\s'"`,;()[\]{}<>/?#]+)@/gi;

const HIGH_ENTROPY_ASSIGNMENT_RE =
  /(?:['"]([A-Za-z0-9_.-]{0,40}(?:api[_-]?key|secret|token|password|passwd|auth[_-]?key|access[_-]?key)[A-Za-z0-9_.-]{0,40})['"]|\b([A-Za-z0-9_.-]{0,40}(?:api[_-]?key|secret|token|password|passwd|auth[_-]?key|access[_-]?key)[A-Za-z0-9_.-]{0,40}))\s*[:=]\s*['"]?([A-Za-z0-9+/=_-]{24,128})['"]?/gi;

export const HIGH_ENTROPY_PLACEHOLDER_RE =
  /(example|dummy|placeholder|synthetic|changeme|your[_-]?|xxxx+|000000|abcdef)/i;
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const PURE_HEX_RE = /^[0-9a-f]{32,64}$/i;

const ANSI_CSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g;
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;

export function computeShannonEntropy(str) {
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

export function stripControlChars(text) {
  return String(text ?? '')
    .replace(ANSI_CSI_RE, '')
    .replace(ANSI_OSC_RE, '')
    .replace(CONTROL_CHARS_RE, '');
}

export function redactValue(raw, kind = 'secret') {
  if (kind === 'private-key' || (typeof raw === 'string' && raw.includes('PRIVATE KEY'))) {
    return '[REDACTED_PRIVATE_KEY]';
  }
  if (kind === 'url-credentials') {
    return '[REDACTED_CREDENTIALS]';
  }
  return '[REDACTED]';
}

export function findKnownSecretMatches(text) {
  const input = String(text ?? '');
  if (!input) return [];

  const matches = [];
  for (const spec of KNOWN_SECRET_PATTERNS) {
    spec.regex.lastIndex = 0;
    let match;
    while ((match = spec.regex.exec(input)) !== null) {
      const raw = match[0];
      if (!spec.isPrivateKey && KNOWN_SECRET_PLACEHOLDER_RE.test(raw)) {
        continue;
      }
      matches.push({
        start: match.index,
        end: match.index + raw.length,
        raw,
        name: spec.name,
        kind: spec.kind
      });
    }
  }
  return matches;
}

export function findUrlCredentialMatches(text) {
  const input = String(text ?? '');
  if (!input || !input.includes('://')) return [];

  const matches = [];
  const seenRanges = new Set();

  URL_CANDIDATE_RE.lastIndex = 0;
  let match;
  while ((match = URL_CANDIDATE_RE.exec(input)) !== null) {
    const fullCandidate = match[0];
    const scheme = match[1];
    const rest = match[2];
    const schemeEnd = match.index + scheme.length;

    // Authority ends at the first /, ?, or #
    const authEndOffset = rest.search(/[/?#]/);
    const rawAuthority = authEndOffset === -1 ? rest : rest.slice(0, authEndOffset);
    const cleanAuthority = rawAuthority.replace(/[),.;\]}]+$/, '');
    const atIdx = cleanAuthority.lastIndexOf('@');
    if (atIdx <= 0) continue;

    const userinfo = cleanAuthority.slice(0, atIdx);
    const hostPart = cleanAuthority.slice(atIdx + 1);
    if (!userinfo || !hostPart) continue;

    // Validate with URL parser first; fall back to authority structure if URL has trailing punctuation or non-standard port
    const cleanUrl = fullCandidate.replace(/[),.;\]}]+$/, '');
    let confirmed = false;
    try {
      const parsed = new URL(cleanUrl);
      if (parsed.username || parsed.password) {
        confirmed = true;
      }
    } catch {
      // Fallback: non-empty userinfo before '@' and plausible host after '@'
      if (/^[A-Za-z0-9._:[\]-]+$/.test(hostPart)) {
        confirmed = true;
      }
    }

    if (confirmed) {
      const start = schemeEnd;
      const end = schemeEnd + atIdx;
      const key = `${start}:${end}`;
      if (!seenRanges.has(key)) {
        seenRanges.add(key);
        matches.push({
          start,
          end,
          raw: userinfo,
          kind: 'url-credentials',
          url: cleanUrl
        });
      }
    }
  }

  // Defense-in-depth fallback for malformed or truncated URL credentials
  URL_CRED_FALLBACK_RE.lastIndex = 0;
  while ((match = URL_CRED_FALLBACK_RE.exec(input)) !== null) {
    const scheme = match[1];
    const userinfo = match[2];
    const start = match.index + scheme.length;
    const end = start + userinfo.length;
    const key = `${start}:${end}`;
    if (!seenRanges.has(key)) {
      seenRanges.add(key);
      matches.push({
        start,
        end,
        raw: userinfo,
        kind: 'url-credentials',
        url: match[0]
      });
    }
  }

  return matches;
}

export function findHighEntropyMatches(text) {
  const input = String(text ?? '');
  if (!input) return [];

  const matches = [];
  HIGH_ENTROPY_ASSIGNMENT_RE.lastIndex = 0;
  let match;
  while ((match = HIGH_ENTROPY_ASSIGNMENT_RE.exec(input)) !== null) {
    const keyName = match[1] ?? match[2];
    const candidate = match[3];
    if (
      HIGH_ENTROPY_PLACEHOLDER_RE.test(candidate) ||
      UUID_RE.test(candidate) ||
      PURE_HEX_RE.test(candidate)
    ) {
      continue;
    }
    if (!/[A-Za-z]/.test(candidate) || !/\d/.test(candidate)) {
      continue;
    }
    const entropy = computeShannonEntropy(candidate);
    if (entropy < 3.85) {
      continue;
    }
    const relOffset = match[0].lastIndexOf(candidate);
    if (relOffset !== -1) {
      const start = match.index + relOffset;
      matches.push({
        start,
        end: start + candidate.length,
        raw: candidate,
        keyName,
        entropy,
        kind: 'secret'
      });
    }
  }

  return matches;
}

export function findSensitiveSpans(text) {
  const input = String(text ?? '');
  if (!input) return [];
  return [
    ...findKnownSecretMatches(input),
    ...findUrlCredentialMatches(input),
    ...findHighEntropyMatches(input)
  ];
}

export function hasSensitiveContent(text) {
  return findSensitiveSpans(text).length > 0;
}

function mergeSpans(spans, maxEnd) {
  const normalized = spans
    .map((span) => ({
      start: Math.max(0, span.start),
      end: Math.min(maxEnd, span.end),
      raw: span.raw,
      kind: span.kind ?? 'secret'
    }))
    .filter((span) => span.end > span.start)
    .sort((a, b) => a.start - b.start || b.end - a.end);

  if (normalized.length <= 1) return normalized;

  const merged = [normalized[0]];
  for (let i = 1; i < normalized.length; i++) {
    const prev = merged[merged.length - 1];
    const curr = normalized[i];
    if (curr.start <= prev.end) {
      if (curr.end > prev.end) {
        prev.end = curr.end;
        prev.raw = undefined;
      }
      if (curr.kind === 'private-key' || prev.kind === 'private-key') {
        prev.kind = 'private-key';
      } else if (curr.kind === 'url-credentials' && prev.kind === 'url-credentials') {
        prev.kind = 'url-credentials';
      } else {
        prev.kind = 'secret';
      }
    } else {
      merged.push(curr);
    }
  }
  return merged;
}

export function redactText(text, extraSpans = []) {
  let out = String(text ?? '');
  if (!out) return out;

  const combined = [...findSensitiveSpans(out), ...extraSpans];
  if (combined.length > 0) {
    const merged = mergeSpans(combined, out.length);
    for (let i = merged.length - 1; i >= 0; i--) {
      const span = merged[i];
      const original = span.raw ?? out.slice(span.start, span.end);
      out = out.slice(0, span.start) + redactValue(original, span.kind) + out.slice(span.end);
    }
  }

  return stripControlChars(out);
}

export const redactSensitiveText = redactText;

export function redactLine(line, extraSpans = [], maxLen = 140) {
  let out = redactText(line, extraSpans);
  out = out.replace(/[\r\n]+/g, ' ').trim();
  if (maxLen > 0 && out.length > maxLen) {
    return out.slice(0, Math.max(0, maxLen - 3)) + '...';
  }
  return out;
}

export function sanitizeDisplayText(text, maxLen = 200) {
  let out = redactText(String(text ?? ''));
  out = out.replace(/[\r\n]+/g, ' ').trim();
  if (maxLen > 0 && out.length > maxLen) {
    return out.slice(0, Math.max(0, maxLen - 3)) + '...';
  }
  return out;
}
