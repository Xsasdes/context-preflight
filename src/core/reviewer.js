/**
 * Layer 2 Semantic Reviewer contract (Stage 1: 100% local transparent preview, 0 network calls).
 * Stage 2 adapters (Ollama / user-configured lightweight API) will implement:
 *   { name: string, review(payload: ReviewPayload): Promise<ReviewResult> }
 */

import { hasSensitiveContent, sanitizeDisplayText } from './redact.js';

export function buildReviewPayload(findings, { maxItems = 10, maxSnippetChars = 140 } = {}) {
  // Collect all (file, line) pairs that contain a deterministic secret finding
  const secretLocations = new Set();
  for (const f of findings) {
    if (f.category === 'secret' || f.containsSecretOnLine) {
      secretLocations.add(`${f.file}::${f.line}`);
    }
  }

  const isExcluded = (f) =>
    f.category === 'secret' ||
    f.containsSecretOnLine === true ||
    secretLocations.has(`${f.file}::${f.line}`);

  const excludedCount = findings.filter(isExcluded).length;

  const candidates = findings
    .filter((f) => !isExcluded(f))
    .slice(0, maxItems)
    .map((f) => {
      const sanitized = sanitizeDisplayText(String(f.snippet ?? ''), maxSnippetChars);
      const safeSnippet = hasSensitiveContent(sanitized) ? '[REDACTED]' : sanitized;
      return {
        file: sanitizeDisplayText(f.file, 200),
        line: f.line,
        ruleId: f.ruleId,
        severity: f.severity,
        category: f.category,
        redactedSnippet: safeSnippet,
        signalSummary: f.meta?.matchedGroups ?? []
      };
    });

  const serialized = JSON.stringify(candidates);
  const estimatedTokens = Math.ceil(serialized.length / 4);

  return {
    schemaVersion: 'context-preflight-review-payload/v1',
    networkCallsMade: 0,
    secretsExcluded: excludedCount,
    candidateCount: candidates.length,
    estimatedTokens,
    candidates
  };
}

export function createNoopReviewer() {
  return {
    name: 'noop-local-preview',
    async review(payload) {
      return {
        reviewer: 'noop-local-preview',
        status: 'preview-only',
        note: 'Stage 1 runs 100% locally with zero network calls. Pluggable Ollama / API adapters will attach to this interface in Stage 2.',
        payload
      };
    }
  };
}
