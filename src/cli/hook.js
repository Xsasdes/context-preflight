import fs from 'node:fs';
import path from 'node:path';
import { toPosixPath } from '../core/ignore.js';
import { DEFAULT_MAX_READ_BYTES, resolveBoundedLimit } from '../core/limits.js';
import { assertSafeFilePath } from '../core/path-safety.js';
import { sanitizeDisplayText } from '../core/redact.js';
import { createTextDocument, isBinaryBuffer } from './sources.js';

const SUPPORTED_HOOK_EVENTS = new Set(['UserPromptSubmit', 'PreToolUse']);

const STATIC_REMEDIATION_BY_CATEGORY = {
  secret: 'Remove or rotate this credential and exclude secret files via .claudeignore.',
  env: 'Verify the endpoint/proxy configuration and keep local overrides out of shared context.',
  classifier: 'Isolate raw logs or sensitive notes via .claudeignore or summarize only the needed context.',
  context: 'Isolate oversized files, raw dumps, or noisy logs via .claudeignore.'
};

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function readHookTargetFile(filePath, baseDir, { offset, limit, maxReadBytes }) {
  const absPath = path.isAbsolute(filePath) ? filePath : path.resolve(baseDir, filePath);
  const rel = path.relative(baseDir, absPath);
  const isOutsideRoot = rel.startsWith('..') || path.isAbsolute(rel);
  const display = !isOutsideRoot && rel ? toPosixPath(rel) : path.basename(absPath);
  const safeDisplay = sanitizeDisplayText(display, 160);

  let checked;
  try {
    checked = assertSafeFilePath(baseDir, absPath, { requireInsideRoot: true });
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { doc: null, warning: null, incompleteReason: null };
    }
    if (err && err.code === 'SYMLINK') {
      return {
        doc: null,
        warning: `Skipped symlinked file or ancestor for ${safeDisplay} in Read hook.`,
        incompleteReason: 'symlink'
      };
    }
    if (err && err.code === 'OUTSIDE_ROOT') {
      return {
        doc: null,
        warning: `Skipped file outside workspace root (${safeDisplay}) in Read hook.`,
        incompleteReason: 'outside_root'
      };
    }
    return {
      doc: null,
      warning: `Unable to stat hooked file ${safeDisplay} (${err?.code || 'FS_ERROR'}).`,
      incompleteReason: err?.code || 'FS_ERROR'
    };
  }

  const { lstat } = checked;
  if (!lstat.isFile()) {
    return { doc: null, warning: null, incompleteReason: null };
  }

  if (lstat.size > maxReadBytes) {
    return {
      doc: {
        displayPath: display,
        rawRelPath: isOutsideRoot ? null : display,
        isOutsideRoot,
        sourceType: 'file',
        byteSize: lstat.size,
        oversized: true,
        entries: []
      },
      warning: null,
      incompleteReason: 'exceeds_max_read_bytes'
    };
  }

  let buf;
  try {
    buf = fs.readFileSync(checked.realTarget);
  } catch (err) {
    return {
      doc: null,
      warning: `Unable to read hooked file ${safeDisplay} (${err?.code || 'FS_ERROR'}).`,
      incompleteReason: err?.code || 'FS_ERROR'
    };
  }

  if (isBinaryBuffer(buf)) {
    return { doc: null, warning: null, incompleteReason: null };
  }

  const allLines = buf.toString('utf8').split(/\r?\n/);
  const hasValidOffset = Number.isInteger(offset) && offset >= 1;
  const hasValidLimit = Number.isInteger(limit) && limit >= 1;

  let entries;
  if (hasValidOffset || hasValidLimit) {
    const startLine = hasValidOffset ? offset : 1;
    const endLine = hasValidLimit
      ? Math.min(allLines.length, startLine + limit - 1)
      : allLines.length;
    entries = [];
    for (let lineNo = startLine; lineNo <= endLine; lineNo++) {
      entries.push({ line: lineNo, text: allLines[lineNo - 1] ?? '' });
    }
  } else {
    entries = allLines.map((text, idx) => ({ line: idx + 1, text }));
  }

  return {
    doc: {
      displayPath: display,
      rawRelPath: isOutsideRoot ? null : display,
      isOutsideRoot,
      sourceType: 'file',
      byteSize: hasValidOffset || hasValidLimit
        ? entries.reduce((sum, e) => sum + Buffer.byteLength(e.text, 'utf8'), 0)
        : lstat.size,
      entries
    },
    warning: null,
    incompleteReason: null
  };
}

/**
 * Parse a Claude Code Hook JSON payload (UserPromptSubmit / PreToolUse) into ScanDocuments.
 * Never throws or echoes raw stdin / fs error messages so fail-open and zero-leak are guaranteed.
 */
export function parseClaudeHookPayload(
  rawStdin,
  fallbackCwd = process.cwd(),
  options = {}
) {
  const trimmed = String(rawStdin ?? '').trim();
  if (!trimmed) {
    return { documents: [], warning: null, incompleteReasons: [] };
  }

  let payload;
  try {
    payload = JSON.parse(trimmed);
  } catch {
    return {
      documents: [],
      warning: 'Invalid Claude Code hook JSON on stdin; failing open.',
      incompleteReasons: ['invalid_hook_json']
    };
  }

  if (!isPlainObject(payload)) {
    return {
      documents: [],
      warning: 'Invalid Claude Code hook payload format; failing open.',
      incompleteReasons: ['invalid_hook_payload']
    };
  }

  const eventName = payload.hook_event_name;
  if (typeof eventName !== 'string' || !SUPPORTED_HOOK_EVENTS.has(eventName)) {
    return {
      documents: [],
      warning: 'Unsupported or missing Claude Code hook_event_name; failing open.',
      incompleteReasons: ['unsupported_hook_event']
    };
  }

  const maxReadBytes = resolveBoundedLimit(
    options.maxReadBytes,
    DEFAULT_MAX_READ_BYTES,
    DEFAULT_MAX_READ_BYTES,
    1,
    { fieldName: 'maxReadBytes', onInvalid: 'fallback' }
  );
  const baseDir =
    typeof payload.cwd === 'string' && payload.cwd.trim()
      ? path.resolve(payload.cwd)
      : path.resolve(fallbackCwd);

  const documents = [];
  const warnings = [];
  const incompleteReasons = [];

  if (eventName === 'UserPromptSubmit') {
    if (typeof payload.prompt === 'string' && payload.prompt.trim().length > 0) {
      documents.push(createTextDocument('<claude-hook:UserPromptSubmit>', payload.prompt, 'text'));
    }
    return { documents, warning: null, incompleteReasons };
  }

  // PreToolUse
  const toolInput = payload.tool_input;
  if (!isPlainObject(toolInput)) {
    return { documents: [], warning: null, incompleteReasons };
  }

  const toolName = typeof payload.tool_name === 'string' ? payload.tool_name : '';

  if (toolName === 'Read') {
    if (typeof toolInput.file_path === 'string' && toolInput.file_path.trim()) {
      const readRes = readHookTargetFile(toolInput.file_path, baseDir, {
        offset: toolInput.offset,
        limit: toolInput.limit,
        maxReadBytes
      });
      if (readRes.warning) warnings.push(readRes.warning);
      if (readRes.incompleteReason) incompleteReasons.push(readRes.incompleteReason);
      if (readRes.doc) documents.push(readRes.doc);
    }
  } else if (toolName === 'Write') {
    // Only inspect the new content being written; never read the existing file on disk
    if (typeof toolInput.content === 'string' && toolInput.content.trim()) {
      documents.push(
        createTextDocument('<claude-hook:PreToolUse:Write>', toolInput.content, 'text')
      );
    }
  } else if (toolName === 'Edit' || toolName === 'MultiEdit') {
    // Only inspect new replacement text; never block cleanup of old secrets on disk
    if (typeof toolInput.new_string === 'string' && toolInput.new_string.trim()) {
      documents.push(
        createTextDocument(`<claude-hook:PreToolUse:${toolName}>`, toolInput.new_string, 'text')
      );
    }
    if (Array.isArray(toolInput.edits)) {
      for (const editItem of toolInput.edits) {
        if (isPlainObject(editItem) && typeof editItem.new_string === 'string' && editItem.new_string.trim()) {
          documents.push(
            createTextDocument(`<claude-hook:PreToolUse:${toolName}>`, editItem.new_string, 'text')
          );
        }
      }
    }
  } else if (toolName === 'Bash') {
    if (typeof toolInput.command === 'string' && toolInput.command.trim()) {
      documents.push(
        createTextDocument('<claude-hook:PreToolUse:Bash>', toolInput.command, 'text')
      );
    }
  } else {
    // Other tools: safely inspect string inputs only, never blindly read files on disk
    const safeToolLabel = sanitizeDisplayText(toolName || 'Tool', 40);
    for (const key of ['command', 'content', 'new_string']) {
      if (typeof toolInput[key] === 'string' && toolInput[key].trim()) {
        documents.push(
          createTextDocument(`<claude-hook:PreToolUse:${safeToolLabel}>`, toolInput[key], 'text')
        );
      }
    }
  }

  return {
    documents,
    warning: warnings.length > 0 ? warnings.join(' ') : null,
    incompleteReasons: [...new Set(incompleteReasons)]
  };
}

export function formatHookFeedback(report) {
  const { summary, findings } = report;
  if (summary.exitCode === 0 || findings.length === 0) return '';

  const tag = summary.exitCode === 2 ? 'BLOCK' : 'WARN';
  const lines = [
    `[context-preflight ${tag}] ${summary.counts.error} error(s), ${summary.counts.warn} warn(s):`
  ];
  for (const f of findings.slice(0, 5)) {
    const safeFile = sanitizeDisplayText(f.file, 160);
    const safeRuleId = sanitizeDisplayText(f.ruleId, 80);
    const staticAction =
      STATIC_REMEDIATION_BY_CATEGORY[f.category] ??
      'Review this finding and isolate noisy or sensitive context via .claudeignore.';
    lines.push(`- (${f.severity}) ${safeFile}:L${f.line} [${safeRuleId}]`);
    lines.push(`  Action: ${staticAction}`);
  }
  if (findings.length > 5) {
    lines.push(
      `... and ${findings.length - 5} more finding(s). Run context-preflight locally for full details.`
    );
  }
  return lines.join('\n');
}
