import fs from 'node:fs';
import path from 'node:path';
import { toPosixPath } from '../core/ignore.js';
import { createTextDocument, isBinaryBuffer } from './sources.js';

/**
 * Parse a Claude Code Hook JSON payload (UserPromptSubmit / PreToolUse) into ScanDocuments.
 * Never throws on malformed/missing inputs so fail-open is guaranteed.
 */
export function parseClaudeHookPayload(rawStdin, fallbackCwd = process.cwd()) {
  const trimmed = String(rawStdin ?? '').trim();
  if (!trimmed) {
    return { documents: [], warning: null };
  }

  let payload;
  try {
    payload = JSON.parse(trimmed);
  } catch (err) {
    return {
      documents: [],
      warning: `Invalid Claude Code hook JSON on stdin (${err.message}); failing open.`
    };
  }

  const baseDir = payload.cwd ? path.resolve(payload.cwd) : path.resolve(fallbackCwd);
  const eventName = payload.hook_event_name || 'Hook';
  const documents = [];

  // 1) UserPromptSubmit hook
  if (typeof payload.prompt === 'string' && payload.prompt.trim().length > 0) {
    documents.push(createTextDocument(`<claude-hook:${eventName}>`, payload.prompt, 'text'));
  }

  // 2) PreToolUse hook
  const toolInput = payload.tool_input;
  if (toolInput && typeof toolInput === 'object') {
    const toolName = payload.tool_name || 'Tool';

    if (typeof toolInput.file_path === 'string' && toolInput.file_path.trim()) {
      const absPath = path.isAbsolute(toolInput.file_path)
        ? toolInput.file_path
        : path.resolve(baseDir, toolInput.file_path);
      try {
        if (fs.existsSync(absPath)) {
          const stat = fs.statSync(absPath);
          if (stat.isFile()) {
            const buf = fs.readFileSync(absPath);
            if (!isBinaryBuffer(buf)) {
              const rel = path.relative(baseDir, absPath);
              const display = rel && !rel.startsWith('..') ? toPosixPath(rel) : path.basename(absPath);
              documents.push(createTextDocument(display, buf.toString('utf8'), 'file', stat.size));
            }
          }
        }
      } catch (err) {
        return {
          documents,
          warning: `Unable to inspect hooked file (${err.message}); failing open.`
        };
      }
    }

    if (typeof toolInput.command === 'string' && toolInput.command.trim()) {
      documents.push(
        createTextDocument(`<claude-hook:${eventName}:${toolName}>`, toolInput.command, 'text')
      );
    }

    if (typeof toolInput.content === 'string' && toolInput.content.trim()) {
      documents.push(
        createTextDocument(`<claude-hook:${eventName}:${toolName}>`, toolInput.content, 'text')
      );
    }

    if (typeof toolInput.new_string === 'string' && toolInput.new_string.trim()) {
      documents.push(
        createTextDocument(`<claude-hook:${eventName}:${toolName}>`, toolInput.new_string, 'text')
      );
    }
  }

  return { documents, warning: null };
}

export function formatHookFeedback(report) {
  const { summary, findings } = report;
  if (summary.exitCode === 0 || findings.length === 0) return '';

  const tag = summary.exitCode === 2 ? 'BLOCK' : 'WARN';
  const lines = [
    `[context-preflight ${tag}] ${summary.counts.error} error(s), ${summary.counts.warn} warn(s):`
  ];
  for (const f of findings.slice(0, 5)) {
    lines.push(`- (${f.severity}) ${f.file}:L${f.line} [${f.ruleId}] ${f.title}`);
    if (f.remediation) lines.push(`  Action: ${f.remediation}`);
  }
  if (findings.length > 5) {
    lines.push(`... and ${findings.length - 5} more finding(s). Run context-preflight locally for full details.`);
  }
  return lines.join('\n');
}
