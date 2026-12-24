import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { loadIgnoreMatcher, toPosixPath } from '../core/ignore.js';

export function isBinaryBuffer(buf) {
  const len = Math.min(buf.length, 8192);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export function createTextDocument(displayPath, content, sourceType = 'text', byteSize = null) {
  const lines = content.split(/\r?\n/);
  return {
    displayPath,
    sourceType,
    byteSize: byteSize ?? Buffer.byteLength(content, 'utf8'),
    entries: lines.map((text, idx) => ({ line: idx + 1, text }))
  };
}

export function collectFileDocuments(targetPaths, { cwd, respectIgnore = true, extraIgnore = [] } = {}) {
  const rootDir = path.resolve(cwd);
  const matcher = loadIgnoreMatcher(rootDir, { respectIgnore, extraPatterns: extraIgnore });
  const documents = [];
  const visited = new Set();

  function walk(absPath, explicitTarget = false) {
    if (!fs.existsSync(absPath)) {
      throw new Error(`Path not found: ${absPath}`);
    }
    const stat = fs.statSync(absPath);
    const relRaw = path.relative(rootDir, absPath);
    const relPosix = toPosixPath(relRaw || path.basename(absPath));

    if (stat.isDirectory()) {
      if (!explicitTarget && relRaw && matcher.isIgnored(relPosix, true)) {
        return;
      }
      const entries = fs.readdirSync(absPath, { withFileTypes: true });
      for (const entry of entries) {
        walk(path.join(absPath, entry.name), false);
      }
      return;
    }

    if (!stat.isFile()) return;
    if (visited.has(absPath)) return;
    visited.add(absPath);

    if (!explicitTarget && matcher.isIgnored(relPosix, false)) {
      return;
    }

    const buf = fs.readFileSync(absPath);
    if (isBinaryBuffer(buf)) return;

    const displayPath = relRaw && !relRaw.startsWith('..') ? relPosix : path.basename(absPath);
    documents.push(createTextDocument(displayPath, buf.toString('utf8'), 'file', stat.size));
  }

  const resolvedTargets = targetPaths.length > 0 ? targetPaths : ['.'];
  for (const t of resolvedTargets) {
    const abs = path.resolve(rootDir, t);
    const isRootDot = path.resolve(abs) === rootDir;
    walk(abs, !isRootDot);
  }

  return { documents, loadedIgnoreFiles: matcher.loadedFiles };
}

export function parseUnifiedDiff(diffText) {
  const docsByFile = new Map();
  let currentFile = null;
  let currentLine = 0;

  for (const rawLine of diffText.split(/\r?\n/)) {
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

    const hunkMatch = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunkMatch) {
      currentLine = Number(hunkMatch[1]);
      continue;
    }

    if (currentFile && rawLine.startsWith('+') && !rawLine.startsWith('+++ ')) {
      docsByFile.get(currentFile).push({
        line: currentLine,
        text: rawLine.slice(1)
      });
      currentLine++;
    }
  }

  const documents = [];
  for (const [filePath, entries] of docsByFile.entries()) {
    if (entries.length === 0) continue;
    documents.push({
      displayPath: filePath,
      sourceType: 'diff',
      byteSize: entries.reduce((sum, e) => sum + Buffer.byteLength(e.text, 'utf8'), 0),
      entries
    });
  }
  return documents;
}

export function collectGitDiffDocuments({ cwd, staged = false, diffRef = null }) {
  const args = staged
    ? ['diff', '--cached', '--unified=0', '--no-color']
    : ['diff', diffRef, '--unified=0', '--no-color'];

  let stdout;
  try {
    stdout = execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: 20 * 1024 * 1024
    });
  } catch (err) {
    throw new Error(`Failed to read git diff (${args.join(' ')}): ${err.message}`);
  }
  return parseUnifiedDiff(stdout);
}

export async function readStdinRaw(stream = process.stdin) {
  const chunks = [];
  for await (const chunk of stream) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function readStdinDocument(stream = process.stdin) {
  const text = await readStdinRaw(stream);
  return [createTextDocument('<stdin>', text, 'text')];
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
      const text = execFileSync(cmd, args, { encoding: 'utf8', maxBuffer: 5 * 1024 * 1024 });
      return [createTextDocument('<clipboard>', text, 'text')];
    } catch {
      // Try next candidate
    }
  }
  throw new Error(
    'Unable to read system clipboard on this platform. Pipe text via "--stdin" instead.'
  );
}
