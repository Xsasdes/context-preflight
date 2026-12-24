/**
 * Bounded resource limit defaults and unified validation/clamping helpers.
 * Zero, negative, NaN, Infinity, non-integer, or out-of-range values are never treated as unlimited.
 */

export const DEFAULT_MAX_READ_BYTES = 2 * 1024 * 1024; // 2 MiB per file
export const DEFAULT_MAX_TOTAL_BYTES = 20 * 1024 * 1024; // 20 MiB total per scan
export const DEFAULT_MAX_FILES = 2000;
export const DEFAULT_MAX_STDIN_BYTES = 1 * 1024 * 1024; // 1 MiB
export const DEFAULT_HOOK_TIMEOUT_MS = 3000; // 3 seconds

export function resolveBoundedLimit(
  candidate,
  defaultValue,
  hardMax,
  hardMin = 1,
  options = {}
) {
  const { fieldName = 'limit', onInvalid = 'throw' } = options;

  if (candidate === undefined || candidate === null) {
    return defaultValue;
  }

  const valid =
    typeof candidate === 'number' &&
    Number.isFinite(candidate) &&
    Number.isInteger(candidate) &&
    candidate >= hardMin &&
    candidate <= hardMax;

  if (valid) {
    return candidate;
  }

  if (onInvalid === 'fallback') {
    return defaultValue;
  }

  throw new Error(
    `Invalid ${fieldName}: must be a finite integer between ${hardMin} and ${hardMax}.`
  );
}
