import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runCli } from '../src/cli/main.js';
import {
  scanDocuments,
  buildReviewPayload,
  compileRulepack,
  loadIgnoreMatcher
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
