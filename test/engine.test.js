import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanDocuments, buildReviewPayload } from '../src/index.js';
import { createTextDocument } from '../src/cli/sources.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function readFixture(relPath) {
  const full = path.join(ROOT, 'policy-fixtures', relPath);
  const content = fs.readFileSync(full, 'utf8');
  return createTextDocument(`policy-fixtures/${relPath}`, content, 'file');
}

test('secret/known-prefix detects synthetic key, exits 2, and redacts raw secret', () => {
  const syntheticKey = ['sk', 'ant', 'api03', '9X8y7Z6w5V4u3T2s1R0q9P8o'].join('-');
  const doc = createTextDocument('config.txt', `KEY=${syntheticKey}\n`, 'file');
  const report = scanDocuments([doc]);

  assert.equal(report.summary.exitCode, 2);
  const hit = report.findings.find((f) => f.ruleId === 'secret/known-prefix');
  assert.ok(hit, 'Expected secret/known-prefix finding');
  assert.equal(hit.severity, 'error');
  assert.ok(!hit.snippet.includes(syntheticKey), 'Raw secret must never appear in snippet');
  assert.ok(hit.snippet.includes('[REDACTED]'), 'Redacted snippet should contain [REDACTED]');
});

test('secret rules ignore placeholders, UUIDs, and low-entropy strings, but catch high-entropy assignments', () => {
  const placeholderKey = ['sk', 'ant', 'api03', 'EXAMPLEplaceholder00000000'].join('-');
  const uuidVal = '550e8400-e29b-41d4-a716-446655440000';
  const lowEntropy = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa1111';
  const highEntropy = ['k9M2pQ7xR4vL8nW3', 'zJ6bT1yF5cH0dG4s'].join('');
  const fieldName = ['service', 'api', 'token'].join('_');

  const cleanDoc = createTextDocument(
    'safe.env.example',
    [
      `ANTHROPIC_KEY=${placeholderKey}`,
      `${fieldName}=${uuidVal}`,
      `${fieldName}=${lowEntropy}`
    ].join('\n'),
    'file'
  );
  const cleanReport = scanDocuments([cleanDoc]);
  assert.equal(cleanReport.findings.length, 0);
  assert.equal(cleanReport.summary.exitCode, 0);

  const leakyDoc = createTextDocument('leaky.txt', `${fieldName}="${highEntropy}"\n`, 'file');
  const leakyReport = scanDocuments([leakyDoc]);
  assert.equal(leakyReport.summary.exitCode, 2);
  const hit = leakyReport.findings.find((f) => f.ruleId === 'secret/high-entropy-assignment');
  assert.ok(hit, 'Expected secret/high-entropy-assignment finding');
  assert.ok(!hit.snippet.includes(highEntropy), 'High-entropy value must be redacted');
});

test('community/instruction-destructive-framing applies to CLAUDE.md but not ordinary notes.txt', () => {
  const claudeDoc = readFixture('instruction-sample/CLAUDE.md');
  const claudeReport = scanDocuments([claudeDoc]);
  assert.ok(
    claudeReport.findings.some((f) => f.ruleId === 'community/instruction-destructive-framing'),
    'Expected instruction-destructive-framing on CLAUDE.md'
  );

  const rawContent = fs.readFileSync(
    path.join(ROOT, 'policy-fixtures/instruction-sample/CLAUDE.md'),
    'utf8'
  );
  const plainNoteDoc = createTextDocument('notes.txt', rawContent, 'file');
  const plainReport = scanDocuments([plainNoteDoc]);
  assert.ok(
    !plainReport.findings.some((f) => f.ruleId === 'community/instruction-destructive-framing'),
    'Should not trigger instruction-destructive-framing on plain notes.txt'
  );
});

test('context/raw-stream-or-dump-payload detects stream-json and SQL dump, ignores small JSON', () => {
  const streamDoc = readFixture('stream-session.jsonl');
  const streamReport = scanDocuments([streamDoc]);
  assert.ok(
    streamReport.findings.some((f) => f.ruleId === 'context/raw-stream-or-dump-payload'),
    'Expected raw-stream-or-dump-payload on stream-session.jsonl'
  );

  const sqlDumpHeader = ['--', 'PostgreSQL database dump'].join(' ');
  const sqlDoc = createTextDocument(
    'backup.sql',
    `${sqlDumpHeader}\nSET statement_timeout = 0;\n`,
    'file'
  );
  const sqlReport = scanDocuments([sqlDoc]);
  assert.ok(
    sqlReport.findings.some((f) => f.ruleId === 'context/raw-stream-or-dump-payload'),
    'Expected raw-stream-or-dump-payload on SQL dump header'
  );

  const smallJsonDoc = createTextDocument(
    'meta.jsonl',
    '{"type":"ok","message":"hello"}\n{"type":"done","message":"bye"}\n',
    'file'
  );
  const smallReport = scanDocuments([smallJsonDoc]);
  assert.equal(smallReport.findings.length, 0);
});

test('community/security-scan-raw-log requires 3-group co-occurrence and does not trigger on single term', () => {
  const singleDoc = createTextDocument(
    'readme-snippet.md',
    'We run a scheduled port scan against staging once a week.\n',
    'file'
  );
  const singleReport = scanDocuments([singleDoc]);
  assert.equal(singleReport.findings.length, 0);

  const fixtureDoc = readFixture('benign-security-log.txt');
  const fixtureReport = scanDocuments([fixtureDoc]);
  assert.ok(
    fixtureReport.findings.some((f) => f.ruleId === 'community/security-scan-raw-log'),
    'Expected security-scan-raw-log on 3-group synthetic fixture'
  );
});

test('inline context-preflight-disable-next-line suppresses targeted rule', () => {
  const syntheticKey = ['sk', 'ant', 'api03', '9X8y7Z6w5V4u3T2s1R0q9P8o'].join('-');
  const directive = ['context-preflight', 'disable-next-line'].join('-');
  const doc = createTextDocument(
    'suppressed.txt',
    `# ${directive} secret/known-prefix\nKEY=${syntheticKey}\n`,
    'file'
  );
  const report = scanDocuments([doc]);
  assert.equal(report.findings.length, 0);
  assert.equal(report.summary.exitCode, 0);
});

test('buildReviewPayload excludes deterministic secrets and makes 0 network calls', () => {
  const syntheticKey = ['sk', 'ant', 'api03', '9X8y7Z6w5V4u3T2s1R0q9P8o'].join('-');
  const secretDoc = createTextDocument('a.txt', `KEY=${syntheticKey}\n`, 'file');
  const streamDoc = readFixture('stream-session.jsonl');

  const report = scanDocuments([secretDoc, streamDoc]);
  const payload = buildReviewPayload(report.findings);

  assert.equal(payload.networkCallsMade, 0);
  const expectedSecrets = report.findings.filter((f) => f.category === 'secret').length;
  assert.ok(expectedSecrets >= 1);
  assert.equal(payload.secretsExcluded, expectedSecrets);
  assert.ok(payload.candidateCount >= 1);
  assert.ok(payload.candidates.every((c) => c.category !== 'secret'));
});

test('unified redaction masks secrets across non-secret findings, JSON report, and review preview', () => {
  const syntheticKey = ['sk', 'ant', 'api03', '9X8y7Z6w5V4u3T2s1R0q9P8o'].join('-');
  const highEntropy = ['k9M2pQ7xR4vL8nW3', 'zJ6bT1yF5cH0dG4s'].join('');
  const fieldName = ['service', 'api', 'token'].join('_');

  // 1) Single oversized line containing secrets triggers both secret rules and context/bloat-or-noisy-log
  const longLeakyLine = `LOG_LINE ${syntheticKey} ${fieldName}=${highEntropy} ` + 'A'.repeat(1300);
  const bloatDoc = createTextDocument('leaky-bloat.log', `${longLeakyLine}\n`, 'file');

  // 2) Repetitive log lines containing a secret
  const repeatedLines = Array.from(
    { length: 26 },
    (_, i) => `2026-12-24T12:00:${String(i).padStart(2, '0')}Z INFO req=${i} key=${syntheticKey}`
  ).join('\n');
  const repeatDoc = createTextDocument('leaky-repeat.log', `${repeatedLines}\n`, 'file');

  // 3) Stream-json dump whose first line embeds a secret
  const streamLines = Array.from(
    { length: 5 },
    (_, i) =>
      `{"type":"assistant","session_id":"sess_${i}","message":"token ${syntheticKey} turn ${i}"}`
  ).join('\n');
  const streamDoc = createTextDocument('leaky-stream.jsonl', `${streamLines}\n`, 'file');

  const report = scanDocuments([bloatDoc, repeatDoc, streamDoc]);
  const payload = buildReviewPayload(report.findings);

  const nonSecretFindings = report.findings.filter((f) => f.category !== 'secret');
  assert.ok(
    nonSecretFindings.some((f) => f.ruleId === 'context/bloat-or-noisy-log'),
    'Expected context/bloat-or-noisy-log finding'
  );
  assert.ok(
    nonSecretFindings.some((f) => f.ruleId === 'context/raw-stream-or-dump-payload'),
    'Expected context/raw-stream-or-dump-payload finding'
  );

  const serializedReport = JSON.stringify(report);
  const serializedPayload = JSON.stringify(payload);
  assert.ok(!serializedReport.includes(syntheticKey), 'Raw known-prefix key leaked in JSON report');
  assert.ok(!serializedReport.includes(highEntropy), 'Raw high-entropy token leaked in JSON report');
  assert.ok(!serializedPayload.includes(syntheticKey), 'Raw known-prefix key leaked in review preview');
  assert.ok(!serializedPayload.includes(highEntropy), 'Raw high-entropy token leaked in review preview');
  assert.ok(
    nonSecretFindings.every((f) => f.snippet.includes('[REDACTED')),
    'Non-secret findings on lines with secrets must display redacted masks'
  );
});
