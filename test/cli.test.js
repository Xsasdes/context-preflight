import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin/context-preflight.js');

function runBin(args, options = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd: options.cwd ?? ROOT,
    input: options.input ?? '',
    encoding: 'utf8'
  });
}

test('CLI --version, --help, invalid flags, and --fail-open exit codes', () => {
  const ver = runBin(['--version']);
  assert.equal(ver.status, 0);
  assert.match(ver.stdout.trim(), /^\d+\.\d+\.\d+$/);

  const help = runBin(['--help']);
  assert.equal(help.status, 0);
  assert.ok(help.stdout.includes('context-preflight'));

  const bad = runBin(['--unknown-flag']);
  assert.equal(bad.status, 3);

  const badFailOpen = runBin(['--unknown-flag', '--fail-open']);
  assert.equal(badFailOpen.status, 0);
});

test('CLI scans policy-fixtures with --no-ignore --json (exit 1) and --block-on warn (exit 2)', () => {
  const res = runBin(['policy-fixtures/', '--no-ignore', '--json']);
  assert.equal(res.status, 1, `Expected exit 1, got ${res.status}: ${res.stderr}`);

  const report = JSON.parse(res.stdout);
  assert.equal(report.summary.counts.error, 0);
  assert.ok(report.summary.counts.warn >= 5);

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  for (const expected of [
    'community/instruction-destructive-framing',
    'context/raw-stream-or-dump-payload',
    'community/security-scan-raw-log',
    'context/bloat-or-noisy-log',
    'env/unofficial-endpoint-or-proxy'
  ]) {
    assert.ok(ruleIds.has(expected), `Expected finding for ${expected}`);
  }

  const blocked = runBin(['policy-fixtures/', '--no-ignore', '--block-on', 'warn']);
  assert.equal(blocked.status, 2);
});

test('CLI --suggest-ignore and --review-preview --json work locally with 0 network calls', () => {
  const suggest = runBin(['policy-fixtures/', '--no-ignore', '--suggest-ignore']);
  assert.equal(suggest.status, 1);
  assert.ok(suggest.stdout.includes('policy-fixtures/stream-session.jsonl'));

  const preview = runBin(['policy-fixtures/', '--no-ignore', '--review-preview', '--json']);
  assert.equal(preview.status, 1);
  const payload = JSON.parse(preview.stdout);
  assert.equal(payload.networkCallsMade, 0);
  assert.ok(payload.candidateCount >= 1);
});

test('CLI --stdin clean text with --quiet exits 0 with empty stdout', () => {
  const res = runBin(['--stdin', '--quiet'], {
    input: 'Hello, please help me write a unit test for an array sort helper.\n'
  });
  assert.equal(res.status, 0);
  assert.equal(res.stdout, '');
});

test('CLI --apply-ignore --yes --sync-geminiignore updates both ignore files in temp dir', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'context-preflight-cli-'));
  try {
    const fixtureContent = fs.readFileSync(
      path.join(ROOT, 'policy-fixtures/stream-session.jsonl'),
      'utf8'
    );
    fs.writeFileSync(path.join(tmpDir, 'session-dump.jsonl'), fixtureContent, 'utf8');

    const res = runBin(['.', '--apply-ignore', '--sync-geminiignore', '--yes'], { cwd: tmpDir });
    assert.equal(res.status, 1);

    const claudeIgnore = fs.readFileSync(path.join(tmpDir, '.claudeignore'), 'utf8');
    const geminiIgnore = fs.readFileSync(path.join(tmpDir, '.geminiignore'), 'utf8');
    assert.ok(claudeIgnore.includes('# >>> context-preflight managed block >>>'));
    assert.ok(claudeIgnore.includes('session-dump.jsonl'));
    assert.ok(geminiIgnore.includes('# >>> context-preflight managed block >>>'));
    assert.ok(geminiIgnore.includes('session-dump.jsonl'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI --staged scans only staged added lines in a temp Git repo with accurate line numbers', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'context-preflight-git-'));
  const runGit = (args) => {
    const res = spawnSync('git', args, { cwd: tmpDir, encoding: 'utf8' });
    assert.equal(res.status, 0, `git ${args.join(' ')} failed: ${res.stderr}`);
  };

  try {
    runGit(['init']);
    runGit(['config', 'user.email', 'test@example.invalid']);
    runGit(['config', 'user.name', 'Test User']);

    const configPath = path.join(tmpDir, 'config.env');
    fs.writeFileSync(configPath, 'APP_ENV=development\nLOG_LEVEL=info\nPORT=3000\n', 'utf8');
    runGit(['add', 'config.env']);
    runGit(['commit', '-m', 'initial commit']);

    const syntheticEnvLine =
      ['ANTHROPIC', 'BASE_URL'].join('_') + '=https://' + 'relay.unofficial-gateway.invalid';

    // Unstaged file should NOT be scanned by --staged
    fs.writeFileSync(path.join(tmpDir, 'unstaged.env'), `${syntheticEnvLine}\n`, 'utf8');

    // Stage a new 4th line in config.env
    fs.appendFileSync(configPath, `${syntheticEnvLine}\n`, 'utf8');
    runGit(['add', 'config.env']);

    const res = runBin(['--staged', '--json'], { cwd: tmpDir });
    assert.equal(res.status, 1, `Expected exit 1, got ${res.status}: ${res.stderr}`);

    const report = JSON.parse(res.stdout);
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].file, 'config.env');
    assert.equal(report.findings[0].line, 4);
    assert.equal(report.findings[0].ruleId, 'env/unofficial-endpoint-or-proxy');
    assert.equal(report.summary.exitCode, 1);

    // Verify --block-on warn exits 2 on staged warning
    const blocked = runBin(['--staged', '--block-on', 'warn'], { cwd: tmpDir });
    assert.equal(blocked.status, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI skips large package-lock.json by default but scans it with --no-ignore or explicit path', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'context-preflight-lockfile-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'index.js'), 'export const ok = true;\n', 'utf8');

    // Create a synthetic package-lock.json larger than 220 KB
    const packages = {};
    for (let i = 0; i < 3000; i += 1) {
      packages[`node_modules/pkg-${i}`] = {
        version: '1.0.0',
        integrity: 'sha512-synthetic'
      };
    }
    const lockContent = JSON.stringify({ name: 'mock', lockfileVersion: 3, packages }, null, 2);
    assert.ok(Buffer.byteLength(lockContent, 'utf8') > 220 * 1024);
    fs.writeFileSync(path.join(tmpDir, 'package-lock.json'), lockContent, 'utf8');

    // Default scan of '.' should skip package-lock.json (exit 0, 0 findings)
    const defaultRes = runBin(['.', '--json'], { cwd: tmpDir });
    assert.equal(defaultRes.status, 0, `Expected exit 0, got ${defaultRes.status}: ${defaultRes.stderr}`);
    const defaultReport = JSON.parse(defaultRes.stdout);
    assert.equal(defaultReport.findings.length, 0);

    // --no-ignore should scan package-lock.json and flag context/bloat-or-noisy-log
    const noIgnoreRes = runBin(['.', '--no-ignore', '--json'], { cwd: tmpDir });
    assert.equal(noIgnoreRes.status, 1, `Expected exit 1, got ${noIgnoreRes.status}: ${noIgnoreRes.stderr}`);
    const noIgnoreReport = JSON.parse(noIgnoreRes.stdout);
    assert.ok(
      noIgnoreReport.findings.some((f) => f.ruleId === 'context/bloat-or-noisy-log'),
      'Expected context/bloat-or-noisy-log finding with --no-ignore'
    );

    // Explicit target path should also scan package-lock.json
    const explicitRes = runBin(['package-lock.json', '--json'], { cwd: tmpDir });
    assert.equal(explicitRes.status, 1, `Expected exit 1, got ${explicitRes.status}: ${explicitRes.stderr}`);
    const explicitReport = JSON.parse(explicitRes.stdout);
    assert.ok(
      explicitReport.findings.some((f) => f.ruleId === 'context/bloat-or-noisy-log'),
      'Expected context/bloat-or-noisy-log finding for explicit package-lock.json'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
