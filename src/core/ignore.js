import fs from 'node:fs';
import path from 'node:path';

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

const MANAGED_START = '# >>> context-preflight managed block >>>';
const MANAGED_END = '# <<< context-preflight managed block <<<';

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

export function loadIgnoreMatcher(rootDir, { respectIgnore = true, extraPatterns = [] } = {}) {
  const rules = [];
  const loadedFiles = [];

  if (respectIgnore && rootDir) {
    // Load .gitignore first, then .claudeignore / .context-preflightignore so AI-specific ignores take precedence.
    for (const name of ['.gitignore', '.claudeignore', '.context-preflightignore']) {
      const fullPath = path.join(rootDir, name);
      if (fs.existsSync(fullPath)) {
        const content = fs.readFileSync(fullPath, 'utf8');
        loadedFiles.push(name);
        for (const line of content.split(/\r?\n/)) {
          const compiled = compileIgnoreRule(line);
          if (compiled) rules.push(compiled);
        }
      }
    }
  }

  for (const pat of extraPatterns) {
    const compiled = compileIgnoreRule(pat);
    if (compiled) rules.push(compiled);
  }

  return {
    loadedFiles,
    isIgnored(relPath, isDir = false) {
      const normalized = toPosixPath(relPath).replace(/^\.\//, '').replace(/\/$/, '');
      if (!normalized) return false;
      const segments = normalized.split('/');
      if (segments.some((seg) => DEFAULT_SKIP_DIRS.has(seg))) {
        return true;
      }

      let ignored =
        respectIgnore && !isDir && DEFAULT_SKIP_FILES.has(path.posix.basename(normalized));
      for (const rule of rules) {
        if (rule.dirOnly) {
          const matched =
            (isDir && rule.dirRegex.test(normalized)) || rule.insideDirRegex.test(normalized);
          if (matched) ignored = !rule.negated;
        } else if (rule.regex.test(normalized)) {
          ignored = !rule.negated;
        }
      }
      return ignored;
    }
  };
}

export function buildIgnoreUpdatePreview(targetFilePath, suggestions) {
  const existed = fs.existsSync(targetFilePath);
  const existing = existed ? fs.readFileSync(targetFilePath, 'utf8') : '';

  const existingLines = new Set(
    existing
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'))
  );

  const uniqueSuggestions = [];
  const seen = new Set();
  for (const item of suggestions) {
    const entry = toPosixPath(item.pattern).replace(/^\.\//, '');
    if (!entry || seen.has(entry)) continue;
    seen.add(entry);
    uniqueSuggestions.push({ pattern: entry, reasons: item.reasons ?? [] });
  }

  const toAdd = uniqueSuggestions.filter((item) => !existingLines.has(item.pattern));
  const alreadyPresent = uniqueSuggestions.filter((item) => existingLines.has(item.pattern));

  const renderManagedBlock = (entries, reasonMap) =>
    [
      MANAGED_START,
      '# Added explicitly by context-preflight --apply-ignore (safe to edit or remove)',
      ...entries.flatMap((pat) => {
        const reasons = reasonMap.get(pat) ?? [];
        return reasons.length > 0 ? [`# Reason: ${reasons.join(', ')}`, pat] : [pat];
      }),
      MANAGED_END
    ].join('\n');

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
    targetFilePath,
    existed,
    toAdd,
    alreadyPresent,
    managedBlock,
    nextContent
  };
}

export function writeIgnoreUpdate(preview) {
  fs.writeFileSync(preview.targetFilePath, preview.nextContent, 'utf8');
}
