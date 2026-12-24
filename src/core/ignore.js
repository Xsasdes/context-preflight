import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { assertNoSymlinkAncestors } from './path-safety.js';

export const HARD_SKIP_DIRS = new Set(['.git']);

export const DEFAULT_SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  '.venv',
  '__pycache__'
]);

export const DEFAULT_SKIP_FILES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'bun.lockb',
  'Cargo.lock',
  'poetry.lock',
  'uv.lock',
  'Pipfile.lock',
  'Gemfile.lock',
  'composer.lock',
  'go.sum',
  'flake.lock'
]);

const IGNORE_FILENAMES = ['.gitignore', '.claudeignore', '.context-preflightignore'];
const MANAGED_START = '# >>> context-preflight managed block >>>';
const MANAGED_END = '# <<< context-preflight managed block <<<';
const UNSAFE_PATTERN_CONTROL_RE = /[\x00-\x1f\x7f]/;
const UNSAFE_GLOB_CHARS_RE = /[*?[\]\\]/;
const SAFE_REASON_ID_RE = /^[a-z0-9][a-z0-9._/-]{1,79}$/i;

function isSafeReasonId(reason) {
  return (
    typeof reason === 'string' &&
    reason.length >= 2 &&
    reason.length <= 80 &&
    SAFE_REASON_ID_RE.test(reason) &&
    !reason.includes('..')
  );
}

export function toPosixPath(filePath) {
  return filePath.split(path.sep).join('/');
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compileIgnoreRule(rawLine) {
  const trimmed = rawLine.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;

  let negated = false;
  let pattern = trimmed;
  if (pattern.startsWith('!')) {
    negated = true;
    pattern = pattern.slice(1);
  }
  const dirOnly = pattern.endsWith('/');
  if (dirOnly) {
    pattern = pattern.slice(0, -1);
  }
  const rooted = pattern.startsWith('/');
  if (rooted) {
    pattern = pattern.slice(1);
  }
  if (!pattern) return null;

  const hasSlash = pattern.includes('/');
  const base = escapeRegex(pattern)
    .replace(/\\\*\\\*\//g, '(?:.*/)?')
    .replace(/\\\*\\\*/g, '.*')
    .replace(/\\\*/g, '[^/]*')
    .replace(/\\\?/g, '[^/]');

  const prefix = rooted || hasSlash ? '^' : '(?:^|/)';

  if (dirOnly) {
    return {
      negated,
      dirOnly: true,
      dirRegex: new RegExp(`${prefix}${base}$`),
      insideDirRegex: new RegExp(`${prefix}${base}/.*$`)
    };
  }

  return {
    negated,
    dirOnly: false,
    regex: new RegExp(`${prefix}${base}(?:/.*)?$`)
  };
}

function applyCompiledRules(rules, relPath, isDir, initialIgnored) {
  let ignored = initialIgnored;
  for (const rule of rules) {
    if (rule.dirOnly) {
      const matched =
        (isDir && rule.dirRegex.test(relPath)) || rule.insideDirRegex.test(relPath);
      if (matched) ignored = !rule.negated;
    } else if (rule.regex.test(relPath)) {
      ignored = !rule.negated;
    }
  }
  return ignored;
}

function readDirectoryIgnoreRules(absDir) {
  const rules = [];
  const loadedNames = [];

  for (const name of IGNORE_FILENAMES) {
    const fullPath = path.join(absDir, name);
    try {
      const lstat = fs.lstatSync(fullPath);
      if (lstat.isSymbolicLink() || !lstat.isFile()) continue;
      const content = fs.readFileSync(fullPath, 'utf8');
      loadedNames.push(name);
      for (const line of content.split(/\r?\n/)) {
        const compiled = compileIgnoreRule(line);
        if (compiled) rules.push(compiled);
      }
    } catch {
      // Ignore missing or unreadable ignore files
    }
  }

  return { rules, loadedNames };
}

export function loadIgnoreMatcher(rootDir, { respectIgnore = true, extraPatterns = [] } = {}) {
  const resolvedRoot = rootDir ? path.resolve(rootDir) : null;
  const loadedFiles = [];
  const dirRuleCache = new Map();

  // Low-priority default rules for non-.git default skip dirs (can be negated by user ignore files)
  const defaultDirRules = [];
  if (respectIgnore) {
    for (const dirName of DEFAULT_SKIP_DIRS) {
      if (HARD_SKIP_DIRS.has(dirName)) continue;
      const compiled = compileIgnoreRule(`${dirName}/`);
      if (compiled) defaultDirRules.push(compiled);
    }
  }

  const extraCompiled = [];
  for (const pat of extraPatterns) {
    const compiled = compileIgnoreRule(pat);
    if (compiled) extraCompiled.push(compiled);
  }

  function getRulesForDir(relDir) {
    if (!respectIgnore || !resolvedRoot) return [];
    if (dirRuleCache.has(relDir)) return dirRuleCache.get(relDir);

    const absDir = relDir ? path.join(resolvedRoot, ...relDir.split('/')) : resolvedRoot;
    const { rules, loadedNames } = readDirectoryIgnoreRules(absDir);
    if (relDir === '') {
      for (const name of loadedNames) loadedFiles.push(name);
    }
    dirRuleCache.set(relDir, rules);
    return rules;
  }

  // Eagerly load root ignore files so loadedFiles is populated immediately
  if (respectIgnore && resolvedRoot) {
    getRulesForDir('');
  }

  return {
    loadedFiles,
    isIgnored(relPath, isDir = false) {
      const normalized = toPosixPath(relPath).replace(/^\.\//, '').replace(/\/$/, '');
      if (!normalized) return false;

      const segments = normalized.split('/');
      // .git is always hard-skipped regardless of respectIgnore or negation rules
      if (segments.some((seg) => HARD_SKIP_DIRS.has(seg))) {
        return true;
      }

      // Low-priority defaults: default skip dirs & lockfiles (overridable via negation)
      let ignored = false;
      if (respectIgnore) {
        if (!isDir && DEFAULT_SKIP_FILES.has(path.posix.basename(normalized))) {
          ignored = true;
        }
        ignored = applyCompiledRules(defaultDirRules, normalized, isDir, ignored);
      }

      // Evaluate layered ignore files from repo root down to parent directory
      if (respectIgnore && resolvedRoot) {
        const rootRules = getRulesForDir('');
        ignored = applyCompiledRules(rootRules, normalized, isDir, ignored);

        // Walk ancestor subdirectories for layered .gitignore/.claudeignore/.context-preflightignore
        for (let depth = 1; depth < segments.length; depth++) {
          const ancestorDir = segments.slice(0, depth).join('/');
          const subPath = segments.slice(depth).join('/');
          if (!subPath) continue;
          const subRules = getRulesForDir(ancestorDir);
          if (subRules.length > 0) {
            ignored = applyCompiledRules(subRules, subPath, isDir, ignored);
          }
        }
      }

      if (extraCompiled.length > 0) {
        ignored = applyCompiledRules(extraCompiled, normalized, isDir, ignored);
      }

      return ignored;
    }
  };
}

export function assertSafeIgnoreTarget(rootDir, targetFilePath) {
  if (!rootDir || !targetFilePath) {
    throw new Error('Ignore target validation requires both rootDir and targetFilePath.');
  }

  const resolvedRoot = path.resolve(rootDir);
  const realRoot = fs.realpathSync(resolvedRoot);
  const resolvedTarget = path.resolve(targetFilePath);
  const parentDir = path.dirname(resolvedTarget);

  const ancestorCheck = assertNoSymlinkAncestors(resolvedRoot, resolvedTarget, {
    allowMissingLeaf: true
  });
  if (!ancestorCheck.lexicallyInsideRoot) {
    throw new Error('Refusing to modify ignore file outside repository root.');
  }

  const realParent = fs.realpathSync(parentDir);
  if (realParent !== realRoot && !realParent.startsWith(realRoot + path.sep)) {
    throw new Error('Refusing to modify ignore file outside repository root.');
  }

  let lstat;
  try {
    lstat = fs.lstatSync(resolvedTarget);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return {
        existed: false,
        realRoot,
        realParent,
        targetFilePath: resolvedTarget
      };
    }
    throw err;
  }

  if (lstat.isSymbolicLink()) {
    throw new Error('Refusing to modify symlinked ignore file.');
  }
  if (!lstat.isFile()) {
    throw new Error('Refusing to modify non-regular ignore target.');
  }

  return {
    existed: true,
    dev: lstat.dev,
    ino: lstat.ino,
    size: lstat.size,
    mtimeMs: lstat.mtimeMs,
    realRoot,
    realParent,
    targetFilePath: resolvedTarget
  };
}

export function normalizeSafeIgnorePattern(rawPattern) {
  if (typeof rawPattern !== 'string') return null;
  if (UNSAFE_PATTERN_CONTROL_RE.test(rawPattern)) return null;

  const posix = toPosixPath(rawPattern).trim();
  if (!posix) return null;

  // Strip leading ./ or /
  const stripped = posix.replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
  if (!stripped) return null;

  // Reject path traversal segments or empty segments
  const segments = stripped.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') return null;
  }

  // Reject Windows drive letters or colon-prefixed paths
  if (/^[A-Za-z]:/.test(segments[0])) return null;

  // Reject leading comment/negation characters or glob metacharacters in filename
  const base = segments[segments.length - 1];
  if (base.startsWith('#') || base.startsWith('!') || stripped.startsWith('#') || stripped.startsWith('!')) {
    return null;
  }
  if (UNSAFE_GLOB_CHARS_RE.test(stripped)) {
    return null;
  }

  // Anchor all repo-relative file paths with leading '/' so root files do not match subdirectories
  return `/${stripped}`;
}

export function buildIgnoreUpdatePreview(rootDirOrTarget, targetFilePathOrSuggestions, maybeSuggestions) {
  let rootDir;
  let targetFilePath;
  let suggestions;

  if (maybeSuggestions === undefined && Array.isArray(targetFilePathOrSuggestions)) {
    // Backward-compatible 2-arg call: buildIgnoreUpdatePreview(targetFilePath, suggestions)
    targetFilePath = path.resolve(rootDirOrTarget);
    rootDir = path.dirname(targetFilePath);
    suggestions = targetFilePathOrSuggestions;
  } else {
    rootDir = path.resolve(rootDirOrTarget);
    targetFilePath = path.resolve(targetFilePathOrSuggestions);
    suggestions = maybeSuggestions ?? [];
  }

  const identity = assertSafeIgnoreTarget(rootDir, targetFilePath);
  let existing = '';
  let snapshot;
  if (identity.existed) {
    const rawBuf = fs.readFileSync(identity.targetFilePath);
    const sha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');
    existing = rawBuf.toString('utf8');
    snapshot = {
      existed: true,
      dev: identity.dev,
      ino: identity.ino,
      size: identity.size,
      mtimeMs: identity.mtimeMs,
      sha256
    };
  } else {
    snapshot = { existed: false };
  }

  const existingLines = new Set(
    existing
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'))
  );

  const uniqueSuggestions = [];
  const rejectedSuggestions = [];
  const seen = new Set();

  for (const item of suggestions) {
    const anchored = normalizeSafeIgnorePattern(item?.pattern);
    if (!anchored) {
      rejectedSuggestions.push(item?.pattern ?? '');
      continue;
    }
    if (seen.has(anchored)) continue;
    seen.add(anchored);
    const safeReasons = Array.isArray(item?.reasons)
      ? item.reasons.filter((r) => isSafeReasonId(r))
      : [];
    uniqueSuggestions.push({ pattern: anchored, reasons: safeReasons });
  }

  const toAdd = uniqueSuggestions.filter((item) => !existingLines.has(item.pattern));
  const alreadyPresent = uniqueSuggestions.filter((item) => existingLines.has(item.pattern));

  const renderManagedBlock = (entries, reasonMap) => {
    const allowedEntries = new Set(entries);
    const blockLines = [
      MANAGED_START,
      '# Added explicitly by context-preflight --apply-ignore (safe to edit or remove)',
      ...entries.flatMap((pat) => {
        const rawReasons = reasonMap.get(pat) ?? [];
        const safeReasons = rawReasons.filter((r) => isSafeReasonId(r));
        return safeReasons.length > 0 ? [`# Reason: ${safeReasons.join(', ')}`, pat] : [pat];
      }),
      MANAGED_END
    ];

    const block = blockLines.join('\n');
    // Final defense-in-depth assertion: no comment line may inject newlines, and every non-comment line must be in allowedEntries
    for (const line of block.split('\n')) {
      if (line.includes('\r')) {
        throw new Error('Refusing to render ignore block containing carriage return characters.');
      }
      if (line.startsWith('#')) continue;
      if (!allowedEntries.has(line)) {
        throw new Error('Refusing to render ignore block with unexpected non-comment entry.');
      }
    }
    return block;
  };

  const reasonMap = new Map(uniqueSuggestions.map((s) => [s.pattern, s.reasons]));
  const startIdx = existing.indexOf(MANAGED_START);
  const endIdx = existing.indexOf(MANAGED_END);

  let managedBlock;
  let nextContent;

  if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
    const existingBlock = existing.slice(startIdx, endIdx + MANAGED_END.length);
    const existingManagedEntries = existingBlock
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));

    const merged = [...existingManagedEntries];
    for (const item of uniqueSuggestions) {
      if (!merged.includes(item.pattern)) merged.push(item.pattern);
    }

    managedBlock = renderManagedBlock(merged, reasonMap);
    nextContent =
      existing.slice(0, startIdx) + managedBlock + existing.slice(endIdx + MANAGED_END.length);
  } else {
    managedBlock = renderManagedBlock(
      uniqueSuggestions.map((s) => s.pattern),
      reasonMap
    );
    if (existing.length === 0) {
      nextContent = `${managedBlock}\n`;
    } else {
      const sep = existing.endsWith('\n') ? '\n' : '\n\n';
      nextContent = `${existing}${sep}${managedBlock}\n`;
    }
  }

  return {
    rootDir,
    targetFilePath: identity.targetFilePath,
    identity,
    snapshot,
    existed: identity.existed,
    toAdd,
    alreadyPresent,
    rejectedSuggestions,
    managedBlock,
    nextContent
  };
}

export function writeIgnoreUpdate(preview) {
  const current = assertSafeIgnoreTarget(preview.rootDir, preview.targetFilePath);
  const snap = preview.snapshot ?? preview.identity;

  if (snap.existed === false) {
    if (current.existed) {
      throw new Error(
        'Ignore target was created after preview; aborting write. Please re-run preview.'
      );
    }
  } else {
    if (!current.existed) {
      throw new Error(
        'Ignore target was removed after preview; aborting write. Please re-run preview.'
      );
    }
    if (
      current.dev !== snap.dev ||
      current.ino !== snap.ino ||
      current.size !== snap.size ||
      current.mtimeMs !== snap.mtimeMs
    ) {
      throw new Error(
        'Ignore target changed after preview; aborting write to preserve edits. Please re-run preview.'
      );
    }
    if (snap.sha256) {
      const currentBuf = fs.readFileSync(preview.targetFilePath);
      const currentSha256 = crypto.createHash('sha256').update(currentBuf).digest('hex');
      if (currentSha256 !== snap.sha256) {
        throw new Error(
          'Ignore target content hash changed after preview; aborting write to preserve edits. Please re-run preview.'
        );
      }
    }
  }

  const dir = path.dirname(preview.targetFilePath);
  const tmpName = `.context-preflight-ignore.${process.pid}.${Date.now()}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const tmpPath = path.join(dir, tmpName);

  let fd = null;
  try {
    fd = fs.openSync(tmpPath, 'wx', 0o600);
    fs.writeFileSync(fd, preview.nextContent, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpPath, preview.targetFilePath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}
