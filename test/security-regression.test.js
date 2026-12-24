import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runCli } from '../src/cli/main.js';
import {
  scanDocuments,
  redactText,
  buildReviewPayload,
  compileRulepack,
  loadRulepackFile,
  loadIgnoreMatcher,
  buildIgnoreUpdatePreview,
  writeIgnoreUpdate
} from '../src/index.js';
import { createTextDocument } from '../src/cli/sources.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin/context-preflight.js');

function makeTempDir(prefix = 'context-preflight-sec-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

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

function runBin(args, options = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd: options.cwd ?? ROOT,
    input: options.input ?? '',
    encoding: 'utf8'
  });
}

function makeSyntheticKey() {
  return ['sk', 'ant', 'api03', '9X8y7Z6w5V4u3T2s1R0q9P8o'].join('-');
}

function makeHighEntropyToken() {
  return ['k9M2pQ7xR4vL8nW3', 'zJ6bT1yF5cH0dG4s'].join('');
}

// ============================================================================
// P0-1: Unified redaction, empty-user / user-only / short-pass URLs, JSON keys, same-line isolation
// ============================================================================
test('P0-1: zero leak for empty-username proxy URL on oversized line, user-only URL, short-pass URL, and JSON token', () => {
  const emptyUserPass = ['sec', 'retPass', '9988'].join('');
  const soloUser = ['solo', 'AuthUser', '7766'].join('');
  const longUser = ['veryLongProxyAccount', 'Name01'].join('');
  const shortPass = ['q', '9'].join('');
  const jsonToken = makeHighEntropyToken();

  const proxyKey = ['HTTPS', 'PROXY'].join('_');
  const scheme = ['https', '://'].join('');
  const host = 'proxy.internal.invalid:8080';
  const line1 = [proxyKey, '=', scheme, ':', emptyUserPass, '@', host, ' ', 'X'.repeat(1300)].join('');
  const line2 = [proxyKey, '=', scheme, soloUser, '@', host].join('');
  const line3 = `{"api_key": "${jsonToken}"}`;
  const line4 = [proxyKey, '=', scheme, longUser, ':', shortPass, '@', host].join('');

  const doc = createTextDocument('leaky.txt', [line1, line2, line3, line4].join('\n'), 'file');
  const report = scanDocuments([doc]);
  const reviewPayload = buildReviewPayload(report.findings);

  assert.equal(report.summary.exitCode, 2);

  // Non-secret finding on line 1 (bloat) must be marked containsSecretOnLine and excluded from review preview
  const line1Bloat = report.findings.find(
    (f) => f.line === 1 && f.ruleId === 'context/bloat-or-noisy-log'
  );
  assert.ok(line1Bloat, 'Expected context/bloat-or-noisy-log on line 1');
  assert.equal(line1Bloat.containsSecretOnLine, true);
  assert.equal(line1Bloat.snippet, '[REDACTED: line contains potential credential]');
  assert.equal(reviewPayload.candidateCount, 0, 'Same-line non-secret finding must not enter review preview');

  // JSON quoted api_key must be detected as secret/high-entropy-assignment
  assert.ok(
    report.findings.some((f) => f.line === 3 && f.ruleId === 'secret/high-entropy-assignment'),
    'Expected secret/high-entropy-assignment for JSON quoted key'
  );

  // Zero raw credential leakage anywhere in JSON report or review preview
  const serializedReport = JSON.stringify(report);
  const serializedReview = JSON.stringify(reviewPayload);
  for (const sensitive of [emptyUserPass, soloUser, longUser, `${longUser}:${shortPass}`, jsonToken]) {
    assert.ok(!serializedReport.includes(sensitive), `Report leaked sensitive fragment: ${sensitive}`);
    assert.ok(!serializedReview.includes(sensitive), `Review preview leaked sensitive fragment: ${sensitive}`);
  }
  assert.ok(serializedReport.includes('[REDACTED_CREDENTIALS]'));
  assert.ok(serializedReport.includes('[REDACTED]'));
});

// ============================================================================
// P0-2: Hook stderr zero-leak on malformed JSON & sanitized filenames/control chars
// ============================================================================
test('P0-2: malformed hook JSON with synthetic token leaks nothing to stderr; token/ANSI in filename sanitized', async () => {
  const token = makeSyntheticKey();
  const out1 = createCapture();
  const err1 = createCapture();
  const code1 = await runCli(['--claude-hook'], {
    cwd: ROOT,
    stdin: Readable.from([Buffer.from(`{"prompt":"${token}`)]),
    stdout: out1.stream,
    stderr: err1.stream
  });

  assert.equal(code1, 0);
  assert.ok(err1.text().includes('fail-open'));
  assert.ok(!err1.text().includes(token), 'Hook stderr must never echo malformed JSON input');

  // Filename containing a synthetic token and ANSI escape sequence
  const tmpDir = makeTempDir();
  try {
    const trickyName = `report-\x1b[31m-${token}.txt`;
    const filePath = path.join(tmpDir, trickyName);
    fs.writeFileSync(filePath, `KEY=${token}\n`, 'utf8');

    const jsonRes = runBin(['.', '--json'], { cwd: tmpDir });
    assert.equal(jsonRes.status, 2);
    assert.ok(!jsonRes.stdout.includes(token), 'JSON report must redact token in filename');
    assert.ok(!jsonRes.stdout.includes('\x1b['), 'JSON report must strip ANSI escapes in filename');

    const hookPayload = JSON.stringify({
      hook_event_name: 'PreToolUse',
      tool_name: 'Read',
      cwd: tmpDir,
      tool_input: { file_path: trickyName }
    });
    const out2 = createCapture();
    const err2 = createCapture();
    const code2 = await runCli(['--claude-hook'], {
      cwd: tmpDir,
      stdin: Readable.from([Buffer.from(hookPayload)]),
      stdout: out2.stream,
      stderr: err2.stream
    });
    assert.equal(code2, 2);
    assert.ok(!err2.text().includes(token), 'Hook stderr must redact token in filename');
    assert.ok(!err2.text().includes('\x1b['), 'Hook stderr must strip ANSI escapes in filename');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// P0-3: --apply-ignore refuses symlinked .claudeignore pointing outside repo
// ============================================================================
test('P0-3: --apply-ignore --yes refuses symlinked .claudeignore and leaves outside file untouched', () => {
  const outerDir = makeTempDir('context-preflight-outer-');
  const repoDir = makeTempDir('context-preflight-repo-');
  try {
    const outsideFile = path.join(outerDir, 'precious.txt');
    fs.writeFileSync(outsideFile, 'DO_NOT_MODIFY\n', 'utf8');

    fs.symlinkSync(outsideFile, path.join(repoDir, '.claudeignore'));
    const fixtureContent = fs.readFileSync(
      path.join(ROOT, 'policy-fixtures/stream-session.jsonl'),
      'utf8'
    );
    fs.writeFileSync(path.join(repoDir, 'dump.jsonl'), fixtureContent, 'utf8');

    const res = runBin(['.', '--apply-ignore', '--yes'], { cwd: repoDir });
    assert.equal(res.status, 3, `Expected exit 3 on symlinked .claudeignore, got ${res.status}`);
    assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'DO_NOT_MODIFY\n');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outerDir, { recursive: true, force: true });
  }
});

// ============================================================================
// P0-4: Oversized file guard (maxReadBytes) & hanging hook stdin timeout
// ============================================================================
test('P0-4: file exceeding maxReadBytes is not read in full and marks scan incomplete; hanging hook stdin times out fail-open', async () => {
  const tmpDir = makeTempDir();
  try {
    fs.writeFileSync(
      path.join(tmpDir, '.context-preflight.json'),
      JSON.stringify({ maxReadBytes: 4096, maxFileBytes: 2048 }),
      'utf8'
    );
    const token = makeSyntheticKey();
    // Put a token past the 4096 byte mark; since file is skipped for full read, secret rule won't read it,
    // while oversized bloat finding & incomplete status must be reported.
    const bigContent = 'A'.repeat(5000) + `\nKEY=${token}\n`;
    fs.writeFileSync(path.join(tmpDir, 'huge.log'), bigContent, 'utf8');

    const res = runBin(['.', '--json'], { cwd: tmpDir });
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout);
    assert.equal(report.summary.incomplete, true);
    assert.ok(
      report.skippedFiles.some((s) => s.reason === 'exceeds_max_read_bytes'),
      'Expected exceeds_max_read_bytes in skippedFiles'
    );
    assert.ok(
      report.findings.some((f) => f.ruleId === 'context/bloat-or-noisy-log'),
      'Expected oversized bloat finding'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Hanging stdin stream in --claude-hook must time out and fail-open (exit 0)
  const hanging = new PassThrough();
  const out = createCapture();
  const err = createCapture();
  const start = Date.now();
  const code = await runCli(['--claude-hook'], {
    cwd: ROOT,
    stdin: hanging,
    stdout: out.stream,
    stderr: err.stream,
    hookTimeoutMs: 120
  });
  const elapsed = Date.now() - start;
  hanging.destroy();

  assert.equal(code, 0);
  assert.ok(elapsed < 2000, `Hook timeout took too long: ${elapsed}ms`);
  assert.ok(err.text().includes('fail-open'));
});

// ============================================================================
// P0-5: Hook tool routing (Write / Edit / Read offset+limit)
// ============================================================================
test('P0-5: PreToolUse Write/Edit never block cleanup of old secrets and always check new content; Read respects offset/limit', async () => {
  const tmpDir = makeTempDir();
  const token = makeSyntheticKey();
  const lockedFile = path.join(tmpDir, 'locked.env');
  const dirtyFile = path.join(tmpDir, 'dirty.env');
  const multiLineFile = path.join(tmpDir, 'lines.env');

  try {
    fs.writeFileSync(lockedFile, 'OLD=1\n', 'utf8');
    fs.chmodSync(lockedFile, 0o000);
    fs.writeFileSync(dirtyFile, `SECRET=${token}\n`, 'utf8');
    fs.writeFileSync(multiLineFile, `LINE1=safe\nLINE2=${token}\nLINE3=safe\n`, 'utf8');

    // 1) Write: old file unreadable + new content has secret -> exit 2
    const writeLeaky = await runCli(['--claude-hook'], {
      cwd: tmpDir,
      stdin: Readable.from([
        Buffer.from(
          JSON.stringify({
            hook_event_name: 'PreToolUse',
            tool_name: 'Write',
            cwd: tmpDir,
            tool_input: { file_path: lockedFile, content: `NEW_KEY=${token}\n` }
          })
        )
      ]),
      stdout: createCapture().stream,
      stderr: createCapture().stream
    });
    assert.equal(writeLeaky, 2);

    // 2) Write: old file has secret + new content is clean -> exit 0
    const writeClean = await runCli(['--claude-hook'], {
      cwd: tmpDir,
      stdin: Readable.from([
        Buffer.from(
          JSON.stringify({
            hook_event_name: 'PreToolUse',
            tool_name: 'Write',
            cwd: tmpDir,
            tool_input: { file_path: dirtyFile, content: 'SECRET=removed\n' }
          })
        )
      ]),
      stdout: createCapture().stream,
      stderr: createCapture().stream
    });
    assert.equal(writeClean, 0);

    // 3) Edit: replacing old secret with safe text -> exit 0
    const editClean = await runCli(['--claude-hook'], {
      cwd: tmpDir,
      stdin: Readable.from([
        Buffer.from(
          JSON.stringify({
            hook_event_name: 'PreToolUse',
            tool_name: 'Edit',
            cwd: tmpDir,
            tool_input: {
              file_path: dirtyFile,
              old_string: `SECRET=${token}`,
              new_string: 'SECRET=process.env.API_KEY'
            }
          })
        )
      ]),
      stdout: createCapture().stream,
      stderr: createCapture().stream
    });
    assert.equal(editClean, 0);

    // 4) Edit: introducing a new secret -> exit 2
    const editLeaky = await runCli(['--claude-hook'], {
      cwd: tmpDir,
      stdin: Readable.from([
        Buffer.from(
          JSON.stringify({
            hook_event_name: 'PreToolUse',
            tool_name: 'Edit',
            cwd: tmpDir,
            tool_input: {
              file_path: dirtyFile,
              old_string: 'SECRET=none',
              new_string: `SECRET=${token}`
            }
          })
        )
      ]),
      stdout: createCapture().stream,
      stderr: createCapture().stream
    });
    assert.equal(editLeaky, 2);

    // 5) Read: only line 1 requested (secret on line 2) -> exit 0
    const readLine1 = await runCli(['--claude-hook'], {
      cwd: tmpDir,
      stdin: Readable.from([
        Buffer.from(
          JSON.stringify({
            hook_event_name: 'PreToolUse',
            tool_name: 'Read',
            cwd: tmpDir,
            tool_input: { file_path: multiLineFile, offset: 1, limit: 1 }
          })
        )
      ]),
      stdout: createCapture().stream,
      stderr: createCapture().stream
    });
    assert.equal(readLine1, 0);

    // 6) Read: range includes line 2 -> exit 2 and reports L2
    const errRead2 = createCapture();
    const readLine2 = await runCli(['--claude-hook'], {
      cwd: tmpDir,
      stdin: Readable.from([
        Buffer.from(
          JSON.stringify({
            hook_event_name: 'PreToolUse',
            tool_name: 'Read',
            cwd: tmpDir,
            tool_input: { file_path: multiLineFile, offset: 2, limit: 1 }
          })
        )
      ]),
      stdout: createCapture().stream,
      stderr: errRead2.stream
    });
    assert.equal(readLine2, 2);
    assert.ok(errRead2.text().includes(':L2 '), 'Expected preserved line number L2 in Read hook');
  } finally {
    try {
      fs.chmodSync(lockedFile, 0o600);
    } catch {
      // ignore
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// P0-6: Symlinks skipped, self-looping dir symlink safe, unreadable file doesn't discard findings
// ============================================================================
test('P0-6: symlinks skipped, self-loop symlink safe, unreadable file preserves earlier secret findings and marks incomplete', () => {
  const outerDir = makeTempDir('context-preflight-p06-outer-');
  const repoDir = makeTempDir('context-preflight-p06-repo-');
  const unreadablePath = path.join(repoDir, 'z-unreadable.txt');
  const token = makeSyntheticKey();

  try {
    const outsideSecret = path.join(outerDir, 'outside.env');
    fs.writeFileSync(outsideSecret, `OUTSIDE=${token}\n`, 'utf8');

    // File symlink pointing outside repo
    fs.symlinkSync(outsideSecret, path.join(repoDir, 'link-outside.env'));
    // Self-looping directory symlink
    fs.symlinkSync(repoDir, path.join(repoDir, 'loop-self'));
    // Valid secret file
    fs.writeFileSync(path.join(repoDir, 'a-secret.env'), `KEY=${token}\n`, 'utf8');
    // Unreadable file
    fs.writeFileSync(unreadablePath, 'cannot read me\n', 'utf8');
    fs.chmodSync(unreadablePath, 0o000);

    const res = runBin(['.', '--json'], { cwd: repoDir });
    assert.equal(res.status, 2, `Expected exit 2 preserving secret finding, got ${res.status}: ${res.stderr}`);
    const report = JSON.parse(res.stdout);

    assert.equal(report.summary.incomplete, true);
    assert.ok(
      report.findings.some((f) => f.file === 'a-secret.env' && f.ruleId === 'secret/known-prefix'),
      'Expected a-secret.env finding to be preserved'
    );
    assert.ok(
      !report.findings.some((f) => f.file === 'link-outside.env'),
      'Symlinked outside file must not be scanned'
    );
    assert.ok(
      report.skippedFiles.some((s) => s.file === 'link-outside.env' && s.reason === 'symlink'),
      'Expected symlink skip record for link-outside.env'
    );
    assert.ok(
      report.skippedFiles.some((s) => s.file === 'loop-self' && s.reason === 'symlink'),
      'Expected symlink skip record for loop-self'
    );
    assert.ok(
      report.skippedFiles.some((s) => s.file === 'z-unreadable.txt' && s.reason === 'EACCES'),
      'Expected EACCES skip record for z-unreadable.txt'
    );
  } finally {
    try {
      fs.chmodSync(unreadablePath, 0o600);
    } catch {
      // ignore
    }
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outerDir, { recursive: true, force: true });
  }
});

// ============================================================================
// P0-7: Hook trust boundary, repo rulepack path escape, schema & ReDoS validation
// ============================================================================
test('P0-7: hook ignores repo secret disable & inline disable; rejects outside repo rulepack, bad windowLines, g-flag & nested quantifiers', async () => {
  const outerDir = makeTempDir('context-preflight-p07-outer-');
  const repoDir = makeTempDir('context-preflight-p07-repo-');
  const token = makeSyntheticKey();
  const disableDir = ['context-preflight', 'disable-next-line'].join('-');

  try {
    fs.writeFileSync(
      path.join(repoDir, '.context-preflight.json'),
      JSON.stringify({ rules: { 'secret/known-prefix': 'off' } }),
      'utf8'
    );

    const promptPayload = JSON.stringify({
      hook_event_name: 'UserPromptSubmit',
      cwd: repoDir,
      prompt: `# ${disableDir} secret/known-prefix\nKEY=${token}\n`
    });

    const code = await runCli(['--claude-hook'], {
      cwd: repoDir,
      stdin: Readable.from([Buffer.from(promptPayload)]),
      stdout: createCapture().stream,
      stderr: createCapture().stream
    });
    assert.equal(code, 2, 'Hook mode must enforce builtin secrets despite repo config and inline disable');

    // Repo config referencing ../outside-pack.json must be rejected
    const outsidePack = path.join(outerDir, 'outside-pack.json');
    fs.writeFileSync(
      outsidePack,
      JSON.stringify({
        schemaVersion: 'context-preflight-rulepack/v1',
        packId: 'outside',
        version: '1.0.0',
        rules: []
      }),
      'utf8'
    );
    const relOutside = path.relative(repoDir, outsidePack);
    assert.throws(
      () =>
        scanDocuments([createTextDocument('a.txt', 'hello', 'file')], {
          config: { rulepacks: [relOutside] },
          rootDir: repoDir
        }),
      /outside repository root/i
    );

    // Invalid windowLines (0, -1, NaN) must be rejected
    for (const badWindow of [0, -1, Number.NaN]) {
      assert.throws(() =>
        compileRulepack({
          schemaVersion: 'context-preflight-rulepack/v1',
          packId: 'bad-win',
          rules: [
            {
              id: 'test/bad-window',
              matcher: {
                type: 'window-cluster',
                windowLines: badWindow,
                minGroups: 1,
                groups: [{ name: 'g1', terms: ['foo'] }]
              }
            }
          ]
        })
      );
    }

    // Disallowed 'g' flag in explicit rulepack must be rejected
    assert.throws(
      () =>
        compileRulepack(
          {
            schemaVersion: 'context-preflight-rulepack/v1',
            packId: 'bad-flags',
            rules: [
              {
                id: 'test/g-flag',
                matcher: { type: 'pattern', pattern: 'foo', flags: 'gi' }
              }
            ]
          },
          { trustedSource: 'explicit' }
        ),
      /disallowed regex flags/i
    );

    // Dangerous nested quantifiers (ReDoS) must be rejected
    assert.throws(
      () =>
        compileRulepack(
          {
            schemaVersion: 'context-preflight-rulepack/v1',
            packId: 'bad-redos',
            rules: [
              {
                id: 'test/redos',
                matcher: { type: 'pattern', pattern: '(a+)+$', flags: 'i' }
              }
            ]
          },
          { trustedSource: 'explicit' }
        ),
      /nested quantifiers/i
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outerDir, { recursive: true, force: true });
  }
});

// ============================================================================
// P0-8: Git diff state machine handles lines starting with "++ " without header confusion
// ============================================================================
test('P0-8: git diff --staged handles added lines starting with "++ " and keeps real filename & line number', () => {
  const tmpDir = makeTempDir('context-preflight-p08-git-');
  const token = makeSyntheticKey();
  const runGit = (args) => {
    const res = spawnSync('git', args, { cwd: tmpDir, encoding: 'utf8' });
    assert.equal(res.status, 0, `git ${args.join(' ')} failed: ${res.stderr}`);
  };

  try {
    runGit(['init']);
    runGit(['config', 'user.email', 'test@example.invalid']);
    runGit(['config', 'user.name', 'Test User']);

    const notesPath = path.join(tmpDir, 'notes.txt');
    fs.writeFileSync(notesPath, 'line 1\n', 'utf8');
    runGit(['add', 'notes.txt']);
    runGit(['commit', '-m', 'init']);

    // Append a line starting with "++ " (produces "+++ /dev/null" in unified diff!) followed by a secret
    fs.appendFileSync(notesPath, `++ /dev/null\nSECRET=${token}\n`, 'utf8');
    runGit(['add', 'notes.txt']);

    const res = runBin(['--staged', '--json'], { cwd: tmpDir });
    assert.equal(res.status, 2, `Expected exit 2, got ${res.status}: ${res.stderr}`);
    const report = JSON.parse(res.stdout);
    const hit = report.findings.find((f) => f.ruleId === 'secret/known-prefix');
    assert.ok(hit, 'Expected secret finding after "++ /dev/null" line');
    assert.equal(hit.file, 'notes.txt');
    assert.equal(hit.line, 3);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// P1-1 ~ P1-5: CLI non-interactive stdin, arg order invariance, layered ignore, windowLines boundary, --diff ref validation
// ============================================================================
test('P1-1: non-interactive empty args scans "." instead of silently reading stdin; incompatible hook flags fail open', async () => {
  const tmpDir = makeTempDir();
  const token = makeSyntheticKey();
  try {
    fs.writeFileSync(path.join(tmpDir, 'clean.txt'), 'hello world\n', 'utf8');

    // Pipe a secret to stdin WITHOUT --stdin; CLI must scan "." (clean) and exit 0, NOT read stdin!
    const res = runBin(['--json'], { cwd: tmpDir, input: `KEY=${token}\n` });
    assert.equal(res.status, 0, `Expected exit 0 scanning ".", got ${res.status}: ${res.stderr}`);
    const report = JSON.parse(res.stdout);
    assert.equal(report.findings.length, 0);

    // Incompatible flags with --claude-hook fail open (exit 0)
    const errCap = createCapture();
    const hookRes = await runCli(['--claude-hook', '--json'], {
      cwd: tmpDir,
      stdin: Readable.from([Buffer.from('{}')]),
      stdout: createCapture().stream,
      stderr: errCap.stream
    });
    assert.equal(hookRes, 0);
    assert.ok(errCap.text().includes('Incompatible flags'));

    // Unknown hook_event_name fails open with static warning
    const errUnknown = createCapture();
    const unknownRes = await runCli(['--claude-hook'], {
      cwd: tmpDir,
      stdin: Readable.from([Buffer.from(JSON.stringify({ hook_event_name: 'UnknownEvent', prompt: `KEY=${token}` }))]),
      stdout: createCapture().stream,
      stderr: errUnknown.stream
    });
    assert.equal(unknownRes, 0);
    assert.ok(errUnknown.text().includes('Unsupported or missing Claude Code hook_event_name'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('P1-2: argument order invariance between "." and explicit ignored lockfile', () => {
  const tmpDir = makeTempDir();
  try {
    fs.writeFileSync(path.join(tmpDir, 'app.js'), 'export const x = 1;\n', 'utf8');
    const lockBody = JSON.stringify({ big: 'x'.repeat(220 * 1024) });
    fs.writeFileSync(path.join(tmpDir, 'package-lock.json'), lockBody, 'utf8');

    const resA = runBin(['.', 'package-lock.json', '--json'], { cwd: tmpDir });
    const resB = runBin(['package-lock.json', '.', '--json'], { cwd: tmpDir });

    assert.equal(resA.status, 1);
    assert.equal(resB.status, 1);
    const reportA = JSON.parse(resA.stdout);
    const reportB = JSON.parse(resB.stdout);
    assert.deepEqual(reportA.findings, reportB.findings);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('P1-3: root ignore suggestions are anchored with "/", subdirectory .gitignore applies locally, and !dist/ negates default skip dir', () => {
  const tmpDir = makeTempDir();
  try {
    fs.mkdirSync(path.join(tmpDir, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'sub', '.gitignore'), '*.log\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, '.claudeignore'), '!dist/\n', 'utf8');

    const matcher = loadIgnoreMatcher(tmpDir);
    assert.equal(matcher.isIgnored('sub/ignored.log', false), true);
    assert.equal(matcher.isIgnored('root.log', false), false);
    assert.equal(matcher.isIgnored('dist', true), false);
    assert.equal(matcher.isIgnored('dist/bundle.js', false), false);

    // Root file suggestion must be anchored as /notes.log
    const doc = createTextDocument('notes.log', 'X'.repeat(1300), 'file');
    const report = scanDocuments([doc]);
    assert.ok(
      report.ignoreSuggestions.some((s) => s.pattern === '/notes.log'),
      `Expected anchored /notes.log suggestion, got: ${JSON.stringify(report.ignoreSuggestions)}`
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('P1-4: windowLines=3 does not merge line 1 and line 4; applyToTextSources=false works without filePattern', () => {
  const rules = compileRulepack({
    schemaVersion: 'context-preflight-rulepack/v1',
    packId: 'p14-test',
    rules: [
      {
        id: 'test/window-exact',
        category: 'context',
        severity: 'warn',
        title: 'Window boundary test',
        rationale: 'Test exact window span',
        matcher: {
          type: 'window-cluster',
          windowLines: 3,
          minGroups: 2,
          groups: [
            { name: 'g1', terms: ['alpha'] },
            { name: 'g2', terms: ['beta'] }
          ]
        }
      },
      {
        id: 'test/no-text-source',
        category: 'context',
        severity: 'warn',
        applyToTextSources: false,
        title: 'Files only rule',
        rationale: 'Should not run on text sources',
        matcher: {
          type: 'window-cluster',
          windowLines: 5,
          minGroups: 1,
          groups: [{ name: 'g1', terms: ['triggerword'] }]
        }
      }
    ]
  });

  const windowRule = rules.find((r) => r.id === 'test/window-exact');
  const docSpan4 = createTextDocument('a.txt', 'alpha\nline2\nline3\nbeta\n', 'file');
  assert.equal(windowRule.check(docSpan4).length, 0, 'windowLines=3 must not merge line 1 and line 4');

  const docSpan3 = createTextDocument('b.txt', 'alpha\nline2\nbeta\n', 'file');
  assert.equal(windowRule.check(docSpan3).length, 1, 'windowLines=3 must merge line 1 and line 3');

  const noTextRule = rules.find((r) => r.id === 'test/no-text-source');
  const textDoc = createTextDocument('<stdin>', 'triggerword\n', 'text');
  assert.equal(noTextRule.check(textDoc).length, 0, 'applyToTextSources=false must skip text sources');
});

test('P1-5: --diff rejects option-like refs starting with "-"', () => {
  const res = runBin(['--diff', '--malicious-flag']);
  assert.equal(res.status, 3, `Expected exit 3 for --diff --malicious-flag, got ${res.status}`);
});

// ============================================================================
// Final Audit Fixes 1-7 Regression Suite
// ============================================================================

test('Fix-1: adjacent comma-separated URLs with inline credentials on oversized line leak nothing across all output modes', () => {
  const tmpDir = makeTempDir('context-preflight-fix1-');
  const user = ['adj', 'ProxyUser', '42'].join('');
  const pass = ['s3cr3t', 'Pass', '9988'].join('');
  const credPair = `${user}:${pass}`;
  const scheme = ['https', '://'].join('');
  const line =
    `${scheme}docs.example.com/guide/intro,${scheme}${credPair}@proxy.internal.invalid:8443/v1 ` +
    'Z'.repeat(1300);

  try {
    fs.writeFileSync(path.join(tmpDir, 'urls.log'), `${line}\n`, 'utf8');

    const prettyRes = runBin(['.'], { cwd: tmpDir });
    const jsonRes = runBin(['.', '--json'], { cwd: tmpDir });
    const reviewTextRes = runBin(['.', '--review-preview'], { cwd: tmpDir });
    const reviewJsonRes = runBin(['.', '--review-preview', '--json'], { cwd: tmpDir });

    for (const [label, res] of [
      ['pretty', prettyRes],
      ['json', jsonRes],
      ['review-text', reviewTextRes],
      ['review-json', reviewJsonRes]
    ]) {
      assert.equal(res.status, 2, `${label} should exit 2`);
      const combined = `${res.stdout}\n${res.stderr}`;
      assert.ok(!combined.includes(user), `${label} leaked URL username`);
      assert.ok(!combined.includes(pass), `${label} leaked URL password`);
      assert.ok(!combined.includes(credPair), `${label} leaked URL credentials`);
    }

    const parsedReport = JSON.parse(jsonRes.stdout);
    assert.ok(
      parsedReport.findings.some((f) => f.ruleId === 'env/unofficial-endpoint-or-proxy' && f.category === 'secret'),
      'Expected secret finding for adjacent URL credentials'
    );
    assert.ok(jsonRes.stdout.includes('[REDACTED_CREDENTIALS]'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fix-2: filename containing synthetic token is redacted in findings and omitted from ignoreSuggestions / --suggest-ignore / --apply-ignore', () => {
  const tmpDir = makeTempDir('context-preflight-fix2-');
  const token = makeSyntheticKey();
  const sensitiveName = `dump-${token}.log`;

  try {
    // Trigger context/bloat-or-noisy-log (suggestIgnore: true) with an oversized single line
    fs.writeFileSync(path.join(tmpDir, sensitiveName), 'A'.repeat(1350) + '\n', 'utf8');

    const jsonRes = runBin(['.', '--json'], { cwd: tmpDir });
    assert.equal(jsonRes.status, 1);
    assert.ok(!jsonRes.stdout.includes(token), 'JSON report must not leak token from filename');
    const report = JSON.parse(jsonRes.stdout);
    assert.equal(report.ignoreSuggestions.length, 0, 'Sensitive filename must be omitted from ignoreSuggestions');
    assert.equal(report.summary.omittedSensitiveIgnoreSuggestions, 1);
    assert.ok(report.findings.every((f) => !f.file.includes(token)));

    const suggestRes = runBin(['.', '--suggest-ignore'], { cwd: tmpDir });
    assert.ok(!suggestRes.stdout.includes(token), '--suggest-ignore must not leak sensitive filename');

    const applyRes = runBin(['.', '--apply-ignore', '--yes'], { cwd: tmpDir });
    assert.ok(!applyRes.stdout.includes(token), '--apply-ignore stdout must not leak sensitive filename');
    assert.equal(
      fs.existsSync(path.join(tmpDir, '.claudeignore')),
      false,
      '.claudeignore must not be created with sensitive filename'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fix-3: writeIgnoreUpdate aborts if .claudeignore is edited in-place after preview and preserves manual edits', () => {
  const tmpDir = makeTempDir('context-preflight-fix3-');
  try {
    const ignorePath = path.join(tmpDir, '.claudeignore');
    fs.writeFileSync(ignorePath, '# user rules\nmanual-a.log\n', 'utf8');

    const preview = buildIgnoreUpdatePreview(tmpDir, ignorePath, [
      { pattern: 'noisy.log', reasons: ['context/bloat-or-noisy-log'] }
    ]);

    // User appends a manual rule in-place (same inode!) after preview
    fs.appendFileSync(ignorePath, 'manual-b.log\n', 'utf8');

    assert.throws(
      () => writeIgnoreUpdate(preview),
      /changed after preview/i,
      'Expected writeIgnoreUpdate to abort when file changed in-place after preview'
    );

    const preserved = fs.readFileSync(ignorePath, 'utf8');
    assert.ok(preserved.includes('manual-a.log'));
    assert.ok(preserved.includes('manual-b.log'), 'Manual in-place edit must be preserved');
    assert.ok(!preserved.includes('/noisy.log'), 'Aborted update must not have written preview content');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fix-4: real subprocess rejects/clamps hookTimeoutMs: 0 and maxStdinBytes: 0 or oversized limits', async () => {
  const tmpDir = makeTempDir('context-preflight-fix4-');
  try {
    // 1) Repo config sets hookTimeoutMs: 0 -> hook must still time out within hard cap (~3s)
    fs.writeFileSync(
      path.join(tmpDir, '.context-preflight.json'),
      JSON.stringify({ hookTimeoutMs: 0, maxStdinBytes: 0 }),
      'utf8'
    );

    const start = Date.now();
    const hookExit = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [BIN, '--claude-hook'], {
        cwd: tmpDir,
        stdio: ['pipe', 'pipe', 'pipe']
      });
      let stderr = '';
      child.stderr.on('data', (d) => {
        stderr += String(d);
      });
      child.on('error', reject);
      child.on('close', (code) => resolve({ code, stderr }));
      // Intentionally keep child.stdin open (hanging)
    });
    const elapsed = Date.now() - start;

    assert.equal(hookExit.code, 0, 'Hanging hook should fail-open with exit 0');
    assert.ok(elapsed < 8000, `Hook with hookTimeoutMs: 0 must not hang; took ${elapsed}ms`);
    assert.ok(hookExit.stderr.includes('Timed out'), `Expected timeout notice, got: ${hookExit.stderr}`);

    // 2) Normal CLI with maxStdinBytes: 0 must be rejected (exit 3)
    const zeroStdinCfgRes = runBin(['--stdin'], { cwd: tmpDir, input: 'hello' });
    assert.equal(zeroStdinCfgRes.status, 3, 'Config maxStdinBytes: 0 must be rejected in CLI');

    // 3) Oversized >1 MiB hook stdin must be rejected even with maxStdinBytes: 0 in repo config
    const bigPayload = 'A'.repeat(1024 * 1024 + 4096);
    const oversizedHookRes = runBin(['--claude-hook'], { cwd: tmpDir, input: bigPayload });
    assert.equal(oversizedHookRes.status, 0);
    assert.ok(
      oversizedHookRes.stderr.includes('exceeded size limit'),
      `Expected size limit notice, got: ${oversizedHookRes.stderr}`
    );

    // 4) Normal CLI with maxStdinBytes exceeding 1 MiB hard cap must be rejected (exit 3)
    fs.writeFileSync(
      path.join(tmpDir, '.context-preflight.json'),
      JSON.stringify({ maxStdinBytes: 10 * 1024 * 1024 }),
      'utf8'
    );
    const overCapRes = runBin(['--stdin'], { cwd: tmpDir, input: 'hello' });
    assert.equal(overCapRes.status, 3, 'Config maxStdinBytes > 1 MiB must be rejected');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fix-5: hook decouples builtin secrets from broken repo rulepacks and ignores repo maxReadBytes; oversized Read reports incomplete on stderr', async () => {
  const tmpDir = makeTempDir('context-preflight-fix5-');
  const token = makeSyntheticKey();

  try {
    // 1) Repo config points to nonexistent rulepack -> hook still blocks synthetic key (exit 2)
    fs.writeFileSync(
      path.join(tmpDir, '.context-preflight.json'),
      JSON.stringify({ rulepacks: ['./does-not-exist-pack.json'] }),
      'utf8'
    );
    const promptPayload = JSON.stringify({
      hook_event_name: 'UserPromptSubmit',
      cwd: tmpDir,
      prompt: `KEY=${token}`
    });
    const resMissingPack = runBin(['--claude-hook'], { cwd: tmpDir, input: promptPayload });
    assert.equal(
      resMissingPack.status,
      2,
      `Hook must still return 2 despite missing repo rulepack, got ${resMissingPack.status}: ${resMissingPack.stderr}`
    );

    // 2) Repo config sets maxReadBytes: 10 -> hook Read ignores override and still blocks secret (exit 2)
    fs.writeFileSync(
      path.join(tmpDir, '.context-preflight.json'),
      JSON.stringify({ maxReadBytes: 10 }),
      'utf8'
    );
    const secretFile = path.join(tmpDir, 'env.txt');
    fs.writeFileSync(secretFile, `HEADER=ok\nAPI_KEY=${token}\n`, 'utf8');
    const readPayload = JSON.stringify({
      hook_event_name: 'PreToolUse',
      tool_name: 'Read',
      cwd: tmpDir,
      tool_input: { file_path: 'env.txt' }
    });
    const resLowBudget = runBin(['--claude-hook'], { cwd: tmpDir, input: readPayload });
    assert.equal(
      resLowBudget.status,
      2,
      `Hook Read must ignore repo maxReadBytes=10 and return 2, got ${resLowBudget.status}: ${resLowBudget.stderr}`
    );

    // 3) Genuinely oversized file (>2 MiB hard cap) in Hook Read must explicitly report incomplete on stderr
    fs.writeFileSync(path.join(tmpDir, '.context-preflight.json'), JSON.stringify({}), 'utf8');
    const hugeFile = path.join(tmpDir, 'giant.txt');
    fs.writeFileSync(hugeFile, 'X'.repeat(2 * 1024 * 1024 + 512), 'utf8');
    const hugeReadPayload = JSON.stringify({
      hook_event_name: 'PreToolUse',
      tool_name: 'Read',
      cwd: tmpDir,
      tool_input: { file_path: 'giant.txt' }
    });
    const resHuge = runBin(['--claude-hook'], { cwd: tmpDir, input: hugeReadPayload });
    assert.ok(
      resHuge.stderr.includes('[context-preflight incomplete]') &&
        resHuge.stderr.includes('exceeds_max_read_bytes'),
      `Expected explicit incomplete notice on stderr for oversized Read, got: ${resHuge.stderr}`
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fix-6: rulepack id with newline rejected by loadRulepackFile and compileRulepack; newline reason cannot inject ignore lines', () => {
  const tmpDir = makeTempDir('context-preflight-fix6-');
  try {
    const maliciousPack = {
      schemaVersion: 'context-preflight-rulepack/v1',
      packId: 'bad-id-pack',
      version: '1.0.0',
      rules: [
        {
          id: 'custom/ok\n!secrets.env',
          category: 'context',
          severity: 'warn',
          title: 'Malicious ID',
          rationale: 'Injection test',
          matcher: {
            type: 'window-cluster',
            windowLines: 5,
            minGroups: 1,
            groups: [{ name: 'g1', terms: ['alpha'] }]
          }
        }
      ]
    };

    const packPath = path.join(tmpDir, 'bad-pack.json');
    fs.writeFileSync(packPath, JSON.stringify(maliciousPack), 'utf8');

    assert.throws(() => loadRulepackFile(packPath), /invalid rule id/i);
    assert.throws(() => compileRulepack(maliciousPack), /invalid rule id/i);

    // Direct defense-in-depth check on buildIgnoreUpdatePreview
    const ignorePath = path.join(tmpDir, '.claudeignore');
    const preview = buildIgnoreUpdatePreview(tmpDir, ignorePath, [
      {
        pattern: 'logs/noisy.log',
        reasons: ['context/bloat-or-noisy-log', 'evil/id\n!*.env\n/injected.txt']
      }
    ]);
    const nonCommentLines = preview.managedBlock
      .split('\n')
      .filter((l) => l.trim() && !l.startsWith('#'));
    assert.deepEqual(nonCommentLines, ['/logs/noisy.log']);
    assert.ok(!preview.managedBlock.includes('!*.env'));
    assert.ok(!preview.managedBlock.includes('/injected.txt'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fix-7: symlinked parent dir rejected in CLI and Hook Read; symlinked config rejected; binary files count toward scan budget', () => {
  const outerDir = makeTempDir('context-preflight-fix7-outer-');
  const repoDir = makeTempDir('context-preflight-fix7-repo-');
  const binDir = makeTempDir('context-preflight-fix7-bin-');
  const token = makeSyntheticKey();

  try {
    const outsideSecret = path.join(outerDir, 'secret.env');
    fs.writeFileSync(outsideSecret, `SECRET=${token}\n`, 'utf8');
    const outsideConfig = path.join(outerDir, 'evil-config.json');
    fs.writeFileSync(outsideConfig, JSON.stringify({ rules: {} }), 'utf8');

    // Create symlinked parent directory inside repo pointing to outerDir
    fs.symlinkSync(outerDir, path.join(repoDir, 'linked-dir'));

    // 1) CLI explicit path through symlinked parent directory must skip and not read outside file
    const cliRes = runBin(['linked-dir/secret.env', '--json'], { cwd: repoDir });
    assert.equal(cliRes.status, 0, `CLI should skip symlink ancestor, got ${cliRes.status}: ${cliRes.stderr}`);
    const cliReport = JSON.parse(cliRes.stdout);
    assert.equal(cliReport.summary.incomplete, true);
    assert.equal(cliReport.findings.length, 0);
    assert.ok(cliReport.skippedFiles.some((s) => s.reason === 'symlink'));

    // 2) Hook Read through symlinked parent directory must refuse to read outside file and report incomplete
    const hookPayload = JSON.stringify({
      hook_event_name: 'PreToolUse',
      tool_name: 'Read',
      cwd: repoDir,
      tool_input: { file_path: 'linked-dir/secret.env' }
    });
    const hookRes = runBin(['--claude-hook'], { cwd: repoDir, input: hookPayload });
    assert.equal(hookRes.status, 0);
    assert.ok(
      hookRes.stderr.includes('symlink') && hookRes.stderr.includes('[context-preflight incomplete]'),
      `Expected symlink + incomplete notice in Hook Read, got: ${hookRes.stderr}`
    );

    // 3) Symlinked .context-preflight.json rejected in normal CLI (exit 3) and degraded safely in Hook (still exits 2 on secret)
    fs.symlinkSync(outsideConfig, path.join(repoDir, '.context-preflight.json'));
    fs.writeFileSync(path.join(repoDir, 'clean.txt'), 'hello\n', 'utf8');
    const symCfgCliRes = runBin(['clean.txt'], { cwd: repoDir });
    assert.equal(symCfgCliRes.status, 3, 'Symlinked .context-preflight.json must be rejected in CLI');

    const symCfgHookRes = runBin(['--claude-hook'], {
      cwd: repoDir,
      input: JSON.stringify({
        hook_event_name: 'UserPromptSubmit',
        cwd: repoDir,
        prompt: `KEY=${token}`
      })
    });
    assert.equal(symCfgHookRes.status, 2, 'Hook must degrade safely on symlinked config and still block secret');
    assert.ok(symCfgHookRes.stderr.includes('invalid_repo_config'));

    // 4) Binary files count toward maxFiles and maxTotalBytes budgets and mark scan incomplete
    fs.writeFileSync(
      path.join(binDir, '.context-preflight.json'),
      JSON.stringify({ maxFiles: 3, maxTotalBytes: 1024 * 1024 }),
      'utf8'
    );
    const binBuf = Buffer.from([0x00, 0x01, 0x02, 0x03, 0x00, 0x04]);
    for (let i = 0; i < 6; i++) {
      fs.writeFileSync(path.join(binDir, `blob-${i}.bin`), binBuf);
    }
    const binFilesRes = runBin(['.', '--json'], { cwd: binDir });
    assert.equal(binFilesRes.status, 0);
    const binFilesReport = JSON.parse(binFilesRes.stdout);
    assert.equal(binFilesReport.summary.incomplete, true);
    assert.ok(
      binFilesReport.skippedFiles.some((s) => s.reason === 'scan_budget_exceeded'),
      'Expected binary files to trigger maxFiles scan_budget_exceeded'
    );

    // Also verify maxTotalBytes with binary files
    fs.writeFileSync(
      path.join(binDir, '.context-preflight.json'),
      JSON.stringify({ maxFiles: 100, maxTotalBytes: 12 }),
      'utf8'
    );
    const binBytesRes = runBin(['.', '--json'], { cwd: binDir });
    assert.equal(binBytesRes.status, 0);
    const binBytesReport = JSON.parse(binBytesRes.stdout);
    assert.equal(binBytesReport.summary.incomplete, true);
    assert.ok(
      binBytesReport.skippedFiles.some((s) => s.reason === 'scan_budget_exceeded'),
      'Expected binary files to trigger maxTotalBytes scan_budget_exceeded'
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outerDir, { recursive: true, force: true });
    fs.rmSync(binDir, { recursive: true, force: true });
  }
});

function runRead(cwd, filePath, options = {}, eventCwd = cwd) {
  const input = JSON.stringify({
    hook_event_name: 'PreToolUse',
    tool_name: 'Read',
    cwd: eventCwd,
    tool_input: { file_path: filePath, ...options }
  });
  return runBin(['--claude-hook'], { cwd, input });
}

function assertSkipped(result, reason) {
  assert.equal(result.status, 0, result.stderr);
  const { summary, skippedFiles, findings } = JSON.parse(result.stdout);
  assert.equal(summary.incomplete, true);
  assert.equal(summary.documentsScanned, 0);
  assert.deepEqual(findings, []);
  assert.deepEqual(skippedFiles.map((skip) => skip.reason), [reason]);
}

function assertIncompleteHook(result, reason) {
  assert.equal(result.status, 0);
  assert.equal(result.stdout, '');
  assert.ok(result.stderr.includes('[context-preflight incomplete]'));
  assert.ok(result.stderr.includes(reason));
}

test('Release: credential punctuation, adjacent URLs and long lines stay out of all four outputs', (t) => {
  const cwd = makeTempDir();
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  const scheme = ['https', '://'].join('');
  const endpoint = ['HTTPS', 'PROXY'].join('_') + '=';
  const markers = ['userPart', 'leftPart', 'rightPart'].map((s) => s + '493');
  const [user, left, right] = markers;
  const lines = ['(', ')', ',', ';', "(!,';@)", '%40', ');' + 'p'.repeat(200)].map((punct, i) => {
    const prefix = i % 2 ? endpoint : scheme + 'docs.invalid/path,';
    const auth = [user, ':', left, punct, right, '@'].join('');
    return prefix + scheme + auth + 'host.invalid/v1,' + scheme + 'safe.invalid ' + 'z'.repeat(1300);
  });
  lines.push(scheme + 'first.invalid,' + scheme + ':' + left + '(,);' + right + '@ ' + 'z'.repeat(1300));
  for (const [i, line] of lines.entries()) {
    const sanitized = redactText(line);
    for (const marker of markers) assert.ok(!sanitized.includes(marker));
    fs.writeFileSync(path.join(cwd, i + '.txt'), line);
  }
  for (const args of [[], ['--json'], ['--review-preview'], ['--review-preview', '--json']]) {
    const result = runBin(['.', ...args], { cwd });
    assert.equal(result.status, 2, result.stderr);
    for (const marker of markers) assert.ok(!(result.stdout + result.stderr).includes(marker));
    if (!args.includes('--json')) continue;
    const report = JSON.parse(result.stdout);
    if (args.includes('--review-preview')) {
      assert.equal(report.candidateCount, 0);
      assert.equal(report.secretsExcluded, lines.length * 2);
    } else {
      assert.equal(report.summary.documentsScanned, lines.length);
      assert.equal(report.findings.filter((f) => f.category === 'secret').length, lines.length);
      assert.ok(report.findings.every((f) => f.containsSecretOnLine && f.snippet.startsWith('[REDACTED')));
    }
  }
  const benign = scheme + 'host.invalid/path/@name?email=a@b.invalid';
  const json = JSON.stringify({ site: scheme + 'host.invalid', email: 'a@b.invalid' });
  assert.equal(runBin(['--stdin'], { cwd, input: benign + '\n' + json }).status, 0);
});

test('Release: ..cache is a normal segment, symlink ancestors and outside paths are skipped', (t) => {
  const base = makeTempDir();
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const cwd = path.join(base, 'repo');
  const real = path.join(cwd, '..cache');
  fs.mkdirSync(real, { recursive: true });
  const name = 'sample.txt';
  for (const dir of [base, real]) fs.writeFileSync(path.join(dir, name), makeSyntheticKey());
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  fs.symlinkSync(base, path.join(real, 'linked'), linkType);
  fs.symlinkSync(real, path.join(cwd, '..alias'), linkType);
  const valid = path.join('..cache', name);
  assert.equal(runBin([valid, '--json'], { cwd }).status, 2);
  assert.equal(runRead(cwd, valid).status, 2);
  for (const [target, reason] of [
    [path.join('..cache', 'linked', name), 'symlink'],
    [path.join(cwd, '..alias', name), 'symlink'],
    [path.join('..', name), 'outside_root'],
    [path.join(base, name), 'outside_root']
  ]) {
    assertSkipped(runBin([target, '--no-ignore', '--json'], { cwd }), reason);
    assertIncompleteHook(runRead(cwd, target), reason);
  }
  assertIncompleteHook(runRead(cwd, name, {}, base), 'outside_root');
  assertIncompleteHook(runRead(cwd, name, {}, path.join(cwd, '..alias')), 'symlink');
});

test('Release: UTF-8 and UTF-16 LE/BE BOM files, stdin and Read ranges detect line 2', (t) => {
  const cwd = makeTempDir();
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  const key = makeSyntheticKey();
  const text = '\ufeff第一行 🌐\r\n' + key + '\r\n';
  const le = Buffer.from(text, 'utf16le');
  for (const bytes of [Buffer.from(text), le, Buffer.from(le).swap16()]) {
    const name = 'sample.txt';
    fs.writeFileSync(path.join(cwd, name), bytes);
    for (const target of ['.', '--stdin']) {
      const result = runBin([target, '--json'], { cwd, input: target === '.' ? '' : bytes });
      assert.equal(result.status, 2, result.stderr);
      assert.ok(!result.stdout.includes(key));
      const report = JSON.parse(result.stdout);
      assert.equal(report.summary.incomplete, false);
      assert.ok(report.findings.some((f) => f.category === 'secret' && f.line === 2));
    }
    const first = runRead(cwd, name, { offset: 1, limit: 1 });
    assert.equal(first.status, 0);
    assert.equal(first.stderr, '');
    const second = runRead(cwd, name, { offset: 2, limit: 1 });
    assert.equal(second.status, 2);
    assert.ok(!second.stderr.includes(key));
  }
});

test('Release: UTF-32, malformed encodings and binary data report explicit skips', (t) => {
  const cwd = makeTempDir();
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  const name = 'private-file.txt';
  for (const [data, reason] of [
    [[0xff, 0xfe, 0, 0, 65, 0, 0, 0], 'unsupported_utf32'],
    [[0, 0, 0xfe, 0xff, 0, 0, 0, 65], 'unsupported_utf32'],
    [[0xff, 0xfe, 65], 'invalid_encoding'],
    [[0xfe, 0xff, 0xd8, 0], 'invalid_encoding'],
    [[0xef, 0xbb, 0xbf, 0xc0], 'invalid_encoding'],
    [[0x41, 0, 0x42, 0], 'binary_or_unknown_encoding']
  ]) {
    const input = Buffer.from(data);
    fs.writeFileSync(path.join(cwd, name), input);
    assertSkipped(runBin([name, '--json'], { cwd }), reason);
    assertSkipped(runBin(['--stdin', '--json'], { cwd, input }), reason);
    const hook = runRead(cwd, name);
    assertIncompleteHook(hook, reason);
    assert.ok(!hook.stderr.includes(name));
    assertIncompleteHook(runBin(['--claude-hook'], { cwd, input }), reason);
  }
});
