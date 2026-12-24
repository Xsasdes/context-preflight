import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { runCli } from '../src/cli/main.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function createCapture() {
  let buf = '';
  return {
    stream: {
      isTTY: false,
      write(chunk) {
        buf += String(chunk);
        return true;
      }
    },
    text: () => buf
  };
}

test('UserPromptSubmit hook blocks (exit 2) on synthetic key and passes (exit 0) on clean prompt', async () => {
  const syntheticKey = ['sk', 'ant', 'api03', '9X8y7Z6w5V4u3T2s1R0q9P8o'].join('-');
  const blockedPayload = JSON.stringify({
    hook_event_name: 'UserPromptSubmit',
    cwd: ROOT,
    prompt: `Please debug with key ${syntheticKey}`
  });

  const out1 = createCapture();
  const err1 = createCapture();
  const code1 = await runCli(['--claude-hook'], {
    cwd: ROOT,
    stdin: Readable.from([Buffer.from(blockedPayload)]),
    stdout: out1.stream,
    stderr: err1.stream
  });

  assert.equal(code1, 2);
  assert.ok(err1.text().includes('[context-preflight BLOCK]'));
  assert.ok(!err1.text().includes(syntheticKey), 'Hook stderr must never echo raw secret');

  const cleanPayload = JSON.stringify({
    hook_event_name: 'UserPromptSubmit',
    cwd: ROOT,
    prompt: 'Refactor the date formatting helper in src/utils.js'
  });

  const out2 = createCapture();
  const err2 = createCapture();
  const code2 = await runCli(['--claude-hook'], {
    cwd: ROOT,
    stdin: Readable.from([Buffer.from(cleanPayload)]),
    stdout: out2.stream,
    stderr: err2.stream
  });

  assert.equal(code2, 0);
  assert.equal(out2.text(), '');
  assert.equal(err2.text(), '');
});

test('PreToolUse hook warns (exit 1) when reading raw stream-session.jsonl fixture', async () => {
  const payload = JSON.stringify({
    hook_event_name: 'PreToolUse',
    tool_name: 'Read',
    cwd: ROOT,
    tool_input: {
      file_path: 'policy-fixtures/stream-session.jsonl'
    }
  });

  const out = createCapture();
  const err = createCapture();
  const code = await runCli(['--claude-hook'], {
    cwd: ROOT,
    stdin: Readable.from([Buffer.from(payload)]),
    stdout: out.stream,
    stderr: err.stream
  });

  assert.equal(code, 1);
  assert.ok(err.text().includes('[context-preflight WARN]'));
  assert.ok(err.text().includes('context/raw-stream-or-dump-payload'));
});

test('Claude hook fails open (exit 0) on malformed JSON with stderr notice', async () => {
  const out = createCapture();
  const err = createCapture();
  const code = await runCli(['--claude-hook'], {
    cwd: ROOT,
    stdin: Readable.from([Buffer.from('{not valid json')]),
    stdout: out.stream,
    stderr: err.stream
  });

  assert.equal(code, 0);
  assert.ok(err.text().includes('fail-open'));
});
