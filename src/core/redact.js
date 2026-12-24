/**
 * Redact sensitive values so raw credentials are never echoed to terminal, JSON, or review previews.
 */

const KNOWN_SECRET_PLACEHOLDER_RE =
  /(example|dummy|placeholder|synthetic|your[_-]?key|changeme|xxxx+|000000|test[_-]?key)/i;

const KNOWN_SECRET_PATTERNS = [
  /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g,
  /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{24,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g
];

const URL_CREDENTIAL_RE = /\b(https?:\/\/)([^:\s'"/@]+:[^@\s'"/]+)@/gi;

const HIGH_ENTROPY_ASSIGNMENT_RE =
  /\b([A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|auth[_-]?key|access[_-]?key)[A-Za-z0-9_.-]*)\s*[:=]\s*['"]?([A-Za-z0-9+/=_-]{24,128})['"]?/gi;

const HIGH_ENTROPY_PLACEHOLDER_RE =
  /(example|dummy|placeholder|synthetic|changeme|your[_-]?|xxxx+|000000|abcdef)/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PURE_HEX_RE = /^[0-9a-f]{32,64}$/i;

function computeShannonEntropy(str) {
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

export function redactValue(raw) {
  if (!raw || typeof raw !== 'string') return '***';
  if (raw.includes('PRIVATE KEY')) {
    return '[REDACTED_PRIVATE_KEY_HEADER]';
  }
  if (raw.length <= 8) {
    return '***';
  }
  const head = raw.slice(0, 4);
  const tail = raw.slice(-2);
  return `${head}***${tail}`;
}

export function findSensitiveSpans(text) {
  const input = String(text ?? '');
  if (!input) return [];

  const spans = [];

  for (const regex of KNOWN_SECRET_PATTERNS) {
    regex.lastIndex = 0;
    let match;
    while ((match = regex.exec(input)) !== null) {
      const raw = match[0];
      if (!raw.includes('PRIVATE KEY') && KNOWN_SECRET_PLACEHOLDER_RE.test(raw)) {
        continue;
      }
      spans.push({ start: match.index, end: match.index + raw.length, raw });
    }
  }

  URL_CREDENTIAL_RE.lastIndex = 0;
  let urlMatch;
  while ((urlMatch = URL_CREDENTIAL_RE.exec(input)) !== null) {
    const scheme = urlMatch[1];
    const creds = urlMatch[2];
    const start = urlMatch.index + scheme.length;
    spans.push({ start, end: start + creds.length, raw: creds });
  }

  HIGH_ENTROPY_ASSIGNMENT_RE.lastIndex = 0;
  let assignMatch;
  while ((assignMatch = HIGH_ENTROPY_ASSIGNMENT_RE.exec(input)) !== null) {
    const candidate = assignMatch[2];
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
    if (computeShannonEntropy(candidate) < 3.85) {
      continue;
    }
    const start = input.indexOf(candidate, assignMatch.index);
    if (start !== -1) {
      spans.push({ start, end: start + candidate.length, raw: candidate });
    }
  }

  return spans;
}

function mergeSpans(spans, maxEnd) {
  const normalized = spans
    .map((span) => ({
      start: Math.max(0, span.start),
      end: Math.min(maxEnd, span.end),
      raw: span.raw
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
    } else {
      merged.push(curr);
    }
  }
  return merged;
}

export function redactSensitiveText(text, extraSpans = []) {
  let out = String(text ?? '');
  if (!out) return out;

  const combined = [...findSensitiveSpans(out), ...extraSpans];
  if (combined.length === 0) return out;

  const merged = mergeSpans(combined, out.length);
  for (let i = merged.length - 1; i >= 0; i--) {
    const span = merged[i];
    const original = span.raw ?? out.slice(span.start, span.end);
    out = out.slice(0, span.start) + redactValue(original) + out.slice(span.end);
  }
  return out;
}

export function redactLine(line, spans = [], maxLen = 140) {
  let out = redactSensitiveText(line, spans);
  out = out.replace(/\r/g, '').trim();
  if (out.length > maxLen) {
    return out.slice(0, maxLen - 3) + '...';
  }
  return out;
}
