/**
 * Layer 2 Semantic Reviewer contract (Stage 1: 100% local transparent preview, 0 network calls).
 * Stage 2 adapters (Ollama / user-configured lightweight API) will implement:
 *   { name: string, review(payload: ReviewPayload): Promise<ReviewResult> }
 */

import { redactSensitiveText } from './redact.js';

export function buildReviewPayload(findings, { maxItems = 10, maxSnippetChars = 140 } = {}) {
  // Never include deterministic secrets in any optional semantic review payload.
  const candidates = findings
    .filter((f) => f.category !== 'secret')
    .slice(0, maxItems)
    .map((f) => ({
      file: f.file,
      line: f.line,
      ruleId: f.ruleId,
      severity: f.severity,
      category: f.category,
      redactedSnippet: redactSensitiveText(String(f.snippet ?? '')).slice(0, maxSnippetChars),
      signalSummary: f.meta?.matchedGroups ?? []
    }));

  const serialized = JSON.stringify(candidates);
  const estimatedTokens = Math.ceil(serialized.length / 4);

  return {
    schemaVersion: 'context-preflight-review-payload/v1',
    networkCallsMade: 0,
    secretsExcluded: findings.filter((f) => f.category === 'secret').length,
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
