import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { loadIgnoreMatcher, toPosixPath } from '../core/ignore.js';
import {
  DEFAULT_HOOK_TIMEOUT_MS,
  DEFAULT_MAX_FILES,
  DEFAULT_MAX_READ_BYTES,
  DEFAULT_MAX_STDIN_BYTES,
  DEFAULT_MAX_TOTAL_BYTES,
  resolveBoundedLimit
} from '../core/limits.js';
import { assertSafeFilePath, isOutsideRoot } from '../core/path-safety.js';
import { sanitizeDisplayText } from '../core/redact.js';

export {
  DEFAULT_HOOK_TIMEOUT_MS,
  DEFAULT_MAX_FILES,
  DEFAULT_MAX_READ_BYTES,
  DEFAULT_MAX_STDIN_BYTES,
  DEFAULT_MAX_TOTAL_BYTES,
  resolveBoundedLimit
};

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;

function hasNullBytePrefix(buf) {
  const len = Math.min(buf.length, 8192);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

// 使用原始字节计预算。先识别四字节 BOM，避免将 UTF-32 LE 误当作 UTF-16 LE。
export function decodeTextBuffer(buf) {
  let encoding = 'utf-8';
  const bom = buf.length >= 4 ? buf.readUInt32BE(0) : null;
  if (bom === 0xfffe0000 || bom === 0x0000feff) {
    return { reason: 'unsupported_utf32' };
  }
  const prefix = buf.length >= 2 ? buf.readUInt16BE(0) : null;
  const utf8Bom = prefix === 0xefbb && buf[2] === 0xbf;
  if (prefix === 0xfffe) {
    encoding = 'utf-16le';
  } else if (prefix === 0xfeff) {
    encoding = 'utf-16be';
  } else if (!utf8Bom && hasNullBytePrefix(buf)) {
    return { reason: 'binary_or_unknown_encoding' };
  }

  try {
    // TextDecoder 移除匹配的 BOM，拒绝残缺码元和非法代理对。
    return { text: new TextDecoder(encoding, { fatal: true }).decode(buf) };
  } catch {
    return { reason: 'invalid_encoding' };
  }
}

export function createTextDocument(
  displayPath,
  content,
  sourceType = 'text',
  byteSize = null,
  extra = {}
) {
  const lines = content.split(/\r?\n/);
  return {
    displayPath,
    rawRelPath: extra.rawRelPath ?? (sourceType === 'file' ? displayPath : null),
    isOutsideRoot: Boolean(extra.isOutsideRoot),
    sourceType,
    byteSize: byteSize ?? Buffer.byteLength(content, 'utf8'),
    entries: lines.map((text, idx) => ({ line: idx + 1, text }))
  };
}

export function walkFilesAndScan(targetPaths, options = {}, onDocument) {
  const {
    cwd = process.cwd(),
    respectIgnore = true,
    extraIgnore = [],
    maxReadBytes: cfgMaxRead,
    maxTotalBytes: cfgMaxTotal,
    maxFiles: cfgMaxFiles
  } = options;

  const maxReadBytes = resolveBoundedLimit(
    cfgMaxRead,
    DEFAULT_MAX_READ_BYTES,
    DEFAULT_MAX_READ_BYTES,
    1,
    { fieldName: 'maxReadBytes', onInvalid: 'fallback' }
  );
  const maxTotalBytes = resolveBoundedLimit(
    cfgMaxTotal,
    DEFAULT_MAX_TOTAL_BYTES,
    DEFAULT_MAX_TOTAL_BYTES,
    1,
    { fieldName: 'maxTotalBytes', onInvalid: 'fallback' }
  );
  const maxFiles = resolveBoundedLimit(
    cfgMaxFiles,
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILES,
    1,
    { fieldName: 'maxFiles', onInvalid: 'fallback' }
  );

  const rootDir = path.resolve(cwd);
  const matcher = loadIgnoreMatcher(rootDir, { respectIgnore, extraPatterns: extraIgnore });
  const visitedFiles = new Set();
  const visitedDirs = new Set();
  const skippedFiles = [];
  let incomplete = false;
  let filesScanned = 0;
  let totalBytesRead = 0;
  let budgetExceeded = false;

  const resolvedTargets = targetPaths.length > 0 ? targetPaths : ['.'];
  const explicitTargets = new Set();
  for (const t of resolvedTargets) {
    const abs = path.resolve(rootDir, t);
    if (abs !== rootDir) {
      explicitTargets.add(abs);
    }
  }

  function recordSkip(relOrName, reason) {
    incomplete = true;
    skippedFiles.push({
      file: sanitizeDisplayText(relOrName, 200),
      reason
    });
  }

  function walk(absPath, isTopLevel = false) {
    if (budgetExceeded) return;

    const relRaw = path.relative(rootDir, absPath);
    const displayPath = toPosixPath(relRaw || path.basename(absPath));
    const isExplicit = isTopLevel || explicitTargets.has(absPath);

    let lstat;
    try {
      lstat = fs.lstatSync(absPath);
    } catch (err) {
      if (isTopLevel && err && err.code === 'ENOENT') {
        throw new Error(`Path not found: ${sanitizeDisplayText(displayPath, 200)}`);
      }
      recordSkip(displayPath, err?.code || 'FS_ERROR');
      return;
    }

    // Never follow symlinks (files or directories)
    if (lstat.isSymbolicLink()) {
      recordSkip(displayPath, 'symlink');
      return;
    }

    if (lstat.isDirectory()) {
      if (!isExplicit && relRaw && matcher.isIgnored(displayPath, true)) {
        return;
      }
      const dirKey = `${lstat.dev}:${lstat.ino}`;
      if (visitedDirs.has(dirKey)) {
        return;
      }
      visitedDirs.add(dirKey);

      let entries;
      try {
        entries = fs.readdirSync(absPath, { withFileTypes: true });
      } catch (err) {
        recordSkip(displayPath, err?.code || 'FS_ERROR');
        return;
      }

      // Sort directory entries for deterministic traversal order
      entries.sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        if (budgetExceeded) break;
        walk(path.join(absPath, entry.name), false);
      }
      return;
    }

    if (!lstat.isFile()) return;
    if (visitedFiles.has(absPath)) return;

    // Evaluate ignore rules BEFORE marking as visited so argument order (e.g. `. lockfile` vs `lockfile .`) is invariant
    if (!isExplicit && matcher.isIgnored(displayPath, false)) {
      return;
    }

    if (filesScanned >= maxFiles) {
      budgetExceeded = true;
      recordSkip(displayPath, 'scan_budget_exceeded');
      return;
    }

    // Oversized file guard: do not read full contents into memory; emit lightweight oversized doc instead
    if (lstat.size > maxReadBytes) {
      visitedFiles.add(absPath);
      filesScanned += 1;
      recordSkip(displayPath, 'exceeds_max_read_bytes');
      const oversizedDoc = {
        displayPath,
        rawRelPath: displayPath,
        isOutsideRoot: false,
        sourceType: 'file',
        byteSize: lstat.size,
        oversized: true,
        entries: []
      };
      onDocument(oversizedDoc);
      return;
    }

    if (totalBytesRead + lstat.size > maxTotalBytes) {
      budgetExceeded = true;
      recordSkip(displayPath, 'scan_budget_exceeded');
      return;
    }

    let buf;
    try {
      buf = fs.readFileSync(absPath);
    } catch (err) {
      visitedFiles.add(absPath);
      recordSkip(displayPath, err?.code || 'FS_ERROR');
      return;
    }

    visitedFiles.add(absPath);
    filesScanned += 1;
    totalBytesRead += buf.length;
    const decoded = decodeTextBuffer(buf);
    if (decoded.reason) {
      recordSkip(displayPath, decoded.reason);
      return;
    }
    onDocument(createTextDocument(displayPath, decoded.text, 'file', buf.length));
  }

  for (const t of resolvedTargets) {
    if (budgetExceeded) break;
    const abs = path.resolve(rootDir, t);
    const relRaw = path.relative(rootDir, abs);
    const displayPath = isOutsideRoot(relRaw) ? path.basename(abs) : toPosixPath(relRaw);
    let checked;
    try {
      checked = assertSafeFilePath(rootDir, abs);
    } catch (err) {
      if (err.code === 'ENOENT') {
        throw new Error(`Path not found: ${sanitizeDisplayText(displayPath, 200)}`);
      }
      const reason = err.code === 'SYMLINK' ? 'symlink'
        : err.code === 'OUTSIDE_ROOT' ? 'outside_root' : err.code || 'FS_ERROR';
      recordSkip(displayPath, reason);
      continue;
    }

    // 通过真实根路径访问同一工作区时，统一回扫描根下的路径以便匹配忽略规则。
    const target = path.resolve(rootDir, path.relative(checked.realRoot, checked.realTarget));
    walk(target, true);
  }

  return {
    loadedIgnoreFiles: matcher.loadedFiles,
    skippedFiles,
    incomplete,
    filesScanned,
    totalBytesRead
  };
}

export function collectFileDocuments(targetPaths, options = {}) {
  const documents = [];
  const stats = walkFilesAndScan(targetPaths, options, (doc) => {
    documents.push(doc);
  });
  return {
    documents,
    loadedIgnoreFiles: stats.loadedIgnoreFiles,
    skippedFiles: stats.skippedFiles,
    incomplete: stats.incomplete
  };
}

export function parseUnifiedDiff(diffText) {
  const docsByFile = new Map();
  let currentFile = null;
  let currentLine = 0;
  let inHunk = false;
  let remainingOld = 0;
  let remainingNew = 0;

  for (const rawLine of diffText.split(/\r?\n/)) {
    if (inHunk) {
      if (rawLine.startsWith('\\ No newline at end of file')) {
        continue;
      }
      if (rawLine.startsWith('+')) {
        if (currentFile) {
          docsByFile.get(currentFile).push({
            line: currentLine,
            text: rawLine.slice(1)
          });
        }
        currentLine += 1;
        if (remainingNew > 0) remainingNew -= 1;
        if (remainingOld === 0 && remainingNew === 0) inHunk = false;
        continue;
      }
      if (rawLine.startsWith('-')) {
        if (remainingOld > 0) remainingOld -= 1;
        if (remainingOld === 0 && remainingNew === 0) inHunk = false;
        continue;
      }
      if (rawLine.startsWith(' ')) {
        currentLine += 1;
        if (remainingOld > 0) remainingOld -= 1;
        if (remainingNew > 0) remainingNew -= 1;
        if (remainingOld === 0 && remainingNew === 0) inHunk = false;
        continue;
      }
      // Any other line terminates the hunk cleanly and falls through to header parsing
      inHunk = false;
    }

    if (rawLine.startsWith('diff --git ')) {
      currentFile = null;
      continue;
    }

    if (rawLine.startsWith('+++ ')) {
      const target = rawLine.slice(4).trim();
      if (target === '/dev/null') {
        currentFile = null;
      } else {
        currentFile = target.startsWith('b/') ? target.slice(2) : target;
        if (!docsByFile.has(currentFile)) {
          docsByFile.set(currentFile, []);
        }
      }
      continue;
    }

    const hunkMatch = rawLine.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
    if (hunkMatch) {
      remainingOld = hunkMatch[2] === undefined ? 1 : Number(hunkMatch[2]);
      currentLine = Number(hunkMatch[3]);
      remainingNew = hunkMatch[4] === undefined ? 1 : Number(hunkMatch[4]);
      inHunk = remainingOld > 0 || remainingNew > 0;
    }
  }

  const documents = [];
  for (const [filePath, entries] of docsByFile.entries()) {
    if (entries.length === 0) continue;
    documents.push({
      displayPath: filePath,
      rawRelPath: filePath,
      isOutsideRoot: false,
      sourceType: 'diff',
      byteSize: entries.reduce((sum, e) => sum + Buffer.byteLength(e.text, 'utf8'), 0),
      entries
    });
  }
  return documents;
}

export function collectGitDiffDocuments({ cwd, staged = false, diffRef = null }) {
  let resolvedRef = null;
  if (!staged) {
    if (
      typeof diffRef !== 'string' ||
      !diffRef.trim() ||
      diffRef.startsWith('-') ||
      CONTROL_CHARS_RE.test(diffRef)
    ) {
      throw new Error('Invalid git diff ref: refs must not start with "-" or contain control characters.');
    }
    try {
      resolvedRef = execFileSync(
        'git',
        ['rev-parse', '--verify', '--end-of-options', diffRef],
        {
          cwd,
          encoding: 'utf8',
          timeout: 15000,
          maxBuffer: 1024 * 1024
        }
      ).trim();
    } catch {
      throw new Error(`Invalid or unknown git ref: ${sanitizeDisplayText(diffRef, 80)}`);
    }
    if (!resolvedRef || resolvedRef.startsWith('-')) {
      throw new Error('Unable to resolve a valid git object for diff ref.');
    }
  }

  const args = [
    '-c',
    'diff.external=',
    '-c',
    'core.textconv=',
    'diff',
    '--no-ext-diff',
    '--no-textconv',
    '--unified=0',
    '--no-color',
    ...(staged ? ['--cached'] : [resolvedRef])
  ];

  let stdout;
  try {
    stdout = execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      timeout: 15000,
      maxBuffer: 10 * 1024 * 1024
    });
  } catch (err) {
    throw new Error(`Failed to read git diff (${err?.code || 'GIT_ERROR'}).`);
  }
  return parseUnifiedDiff(stdout);
}

export function readStdinRaw(
  stream = process.stdin,
  { maxBytes = DEFAULT_MAX_STDIN_BYTES, timeoutMs, enforceTimeout = false } = {}
) {
  const effectiveMaxBytes = resolveBoundedLimit(
    maxBytes,
    DEFAULT_MAX_STDIN_BYTES,
    DEFAULT_MAX_STDIN_BYTES,
    1,
    { fieldName: 'maxStdinBytes', onInvalid: 'fallback' }
  );
  const shouldTimeout = enforceTimeout || (timeoutMs !== undefined && timeoutMs !== null);
  const effectiveTimeoutMs = shouldTimeout
    ? resolveBoundedLimit(
        timeoutMs,
        DEFAULT_HOOK_TIMEOUT_MS,
        DEFAULT_HOOK_TIMEOUT_MS,
        1,
        { fieldName: 'hookTimeoutMs', onInvalid: 'fallback' }
      )
    : 0;

  return new Promise((resolve, reject) => {
    const chunks = [];
    let bytesRead = 0;
    let settled = false;
    let timer = null;

    function cleanup() {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      stream.removeListener('data', onData);
      stream.removeListener('end', onEnd);
      stream.removeListener('error', onError);
      stream.removeListener('close', onEnd);
      if (typeof stream.pause === 'function') {
        try {
          stream.pause();
        } catch {
          // ignore
        }
      }
    }

    function finish(result) {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    }

    function onData(chunk) {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
      bytesRead += buf.length;
      if (bytesRead > effectiveMaxBytes) {
        finish({ text: '', exceeded: true, timedOut: false, bytesRead });
        return;
      }
      chunks.push(buf);
    }

    function onEnd() {
      finish({
        ...decodeTextBuffer(Buffer.concat(chunks)),
        exceeded: false,
        timedOut: false,
        bytesRead
      });
    }

    function onError(err) {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    }

    if (effectiveTimeoutMs > 0) {
      timer = setTimeout(() => {
        finish({
          text: '',
          exceeded: false,
          timedOut: true,
          bytesRead
        });
      }, effectiveTimeoutMs);
    }

    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('close', onEnd);
    stream.on('error', onError);
    if (typeof stream.resume === 'function') {
      stream.resume();
    }
  });
}

export async function readStdinDocument(stream = process.stdin, opts = {}) {
  const res = await readStdinRaw(stream, opts);
  if (res.exceeded) {
    throw new Error(`Standard input exceeded maximum size limit (${opts.maxBytes ?? DEFAULT_MAX_STDIN_BYTES} bytes).`);
  }
  if (res.timedOut) {
    throw new Error('Timed out while reading from standard input.');
  }
  if (res.reason) {
    return { documents: [], skippedFiles: [{ file: '<stdin>', reason: res.reason }] };
  }
  return { documents: [createTextDocument('<stdin>', res.text, 'text', res.bytesRead)], skippedFiles: [] };
}

export function readClipboardDocument() {
  const candidates =
    process.platform === 'darwin'
      ? [['pbpaste', []]]
      : process.platform === 'win32'
        ? [['powershell', ['-NoProfile', '-Command', 'Get-Clipboard']]]
        : [
            ['wl-paste', ['--no-newline']],
            ['xclip', ['-selection', 'clipboard', '-o']],
            ['xsel', ['--clipboard', '--output']]
          ];

  for (const [cmd, args] of candidates) {
    try {
      const text = execFileSync(cmd, args, {
        encoding: 'utf8',
        timeout: 5000,
        maxBuffer: 5 * 1024 * 1024
      });
      return [createTextDocument('<clipboard>', text, 'text')];
    } catch {
      // Try next candidate
    }
  }
  throw new Error(
    'Unable to read system clipboard on this platform. Pipe text via "--stdin" instead.'
  );
}
