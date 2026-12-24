import contextRawDump from './context-raw-dump.js';
import contextBloat from './context-bloat.js';
import secretPatterns from './secret-patterns.js';
import secretHighEntropy from './secret-high-entropy.js';
import envProxyOverride from './env-proxy-override.js';

export const BUILTIN_RULES = [
  contextRawDump,
  contextBloat,
  secretPatterns,
  secretHighEntropy,
  envProxyOverride
];
