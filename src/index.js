export {
  scanDocuments,
  createScanSession,
  computeExitCode,
  loadProjectConfig
} from './core/engine.js';
export { loadRulepackFile, compileRulepack, DEFAULT_RULEPACK_PATH, isValidRuleId } from './core/rulepack.js';
export {
  DEFAULT_MAX_READ_BYTES,
  DEFAULT_MAX_TOTAL_BYTES,
  DEFAULT_MAX_FILES,
  DEFAULT_MAX_STDIN_BYTES,
  DEFAULT_HOOK_TIMEOUT_MS,
  resolveBoundedLimit
} from './core/limits.js';
export { assertSafeFilePath, assertNoSymlinkAncestors } from './core/path-safety.js';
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
