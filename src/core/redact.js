/**
 * Redact sensitive values so raw credentials are never echoed to terminal, JSON, or review previews.
 */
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

export function redactLine(line, spans = [], maxLen = 140) {
  let out = String(line ?? '');
  if (spans.length > 0) {
    const sorted = [...spans].sort((a, b) => b.start - a.start);
    for (const span of sorted) {
      const start = Math.max(0, span.start);
      const end = Math.min(out.length, span.end);
      const original = span.raw ?? out.slice(start, end);
      out = out.slice(0, start) + redactValue(original) + out.slice(end);
    }
  }
  out = out.replace(/\r/g, '').trim();
  if (out.length > maxLen) {
    return out.slice(0, maxLen - 3) + '...';
  }
  return out;
}
