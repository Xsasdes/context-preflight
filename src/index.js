export {
  scanDocuments,
  createScanSession,
  computeExitCode,
  loadProjectConfig
} from './core/engine.js';
export { loadRulepackFile, compileRulepack, DEFAULT_RULEPACK_PATH } from './core/rulepack.js';
export {
  loadIgnoreMatcher,
  assertSafeIgnoreTarget,
  normalizeSafeIgnorePattern,
  buildIgnoreUpdatePreview,
  writeIgnoreUpdate
} from './core/ignore.js';
export { buildReviewPayload, createNoopReviewer } from './core/reviewer.js';
export {
  redactValue,
  redactText,
  redactLine,
  sanitizeDisplayText,
  findSensitiveSpans
} from './core/redact.js';
export { parseClaudeHookPayload, formatHookFeedback } from './cli/hook.js';
export { BUILTIN_RULES } from './rules/index.js';
