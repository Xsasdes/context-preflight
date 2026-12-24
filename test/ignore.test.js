import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  loadIgnoreMatcher,
  buildIgnoreUpdatePreview,
  writeIgnoreUpdate
} from '../src/core/ignore.js';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'context-preflight-ignore-'));
}

test('.claudeignore takes precedence over .gitignore negation rules', () => {
  const dir = makeTempDir();
  try {
    fs.writeFileSync(
      path.join(dir, '.gitignore'),
      '*.log\n!policy-fixtures/*.log\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, '.claudeignore'),
      'policy-fixtures/\n',
      'utf8'
    );

    const matcher = loadIgnoreMatcher(dir);
    assert.deepEqual(matcher.loadedFiles, ['.gitignore', '.claudeignore']);
    assert.equal(matcher.isIgnored('policy-fixtures', true), true);
    assert.equal(matcher.isIgnored('policy-fixtures/bloated-log-sample.log', false), true);
    assert.equal(matcher.isIgnored('src/app.js', false), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('buildIgnoreUpdatePreview and writeIgnoreUpdate are idempotent across repeated runs', () => {
  const dir = makeTempDir();
  try {
    const target = path.join(dir, '.claudeignore');
    fs.writeFileSync(target, '# Existing rules\n.env\n', 'utf8');

    const suggestions = [
      { pattern: 'logs/raw.log', reasons: ['context/bloat-or-noisy-log'] },
      { pattern: 'dumps/session.jsonl', reasons: ['context/raw-stream-or-dump-payload'] }
    ];

    const first = buildIgnoreUpdatePreview(dir, target, suggestions);
    assert.equal(first.toAdd.length, 2);
    assert.equal(first.alreadyPresent.length, 0);
    writeIgnoreUpdate(first);

    const contentAfterFirst = fs.readFileSync(target, 'utf8');
    assert.ok(contentAfterFirst.includes('# >>> context-preflight managed block >>>'));
    assert.ok(contentAfterFirst.includes('/logs/raw.log'));
    assert.ok(contentAfterFirst.includes('/dumps/session.jsonl'));

    const second = buildIgnoreUpdatePreview(dir, target, suggestions);
    assert.equal(second.toAdd.length, 0);
    assert.equal(second.alreadyPresent.length, 2);
    writeIgnoreUpdate(second);

    const contentAfterSecond = fs.readFileSync(target, 'utf8');
    assert.equal(contentAfterSecond, contentAfterFirst);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('common package lockfiles are ignored by default when respectIgnore is true', () => {
  const dir = makeTempDir();
  try {
    const matcher = loadIgnoreMatcher(dir);
    assert.equal(matcher.isIgnored('package-lock.json', false), true);
    assert.equal(matcher.isIgnored('subdir/pnpm-lock.yaml', false), true);
    assert.equal(matcher.isIgnored('yarn.lock', false), true);
    assert.equal(matcher.isIgnored('src/index.js', false), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('common package lockfiles can be audited via respectIgnore: false or explicit negation rule', () => {
  const dir = makeTempDir();
  try {
    const noIgnoreMatcher = loadIgnoreMatcher(dir, { respectIgnore: false });
    assert.equal(noIgnoreMatcher.isIgnored('package-lock.json', false), false);
    assert.equal(noIgnoreMatcher.isIgnored('subdir/pnpm-lock.yaml', false), false);

    fs.writeFileSync(path.join(dir, '.context-preflightignore'), '!package-lock.json\n', 'utf8');
    const negatedMatcher = loadIgnoreMatcher(dir, { respectIgnore: true });
    assert.equal(negatedMatcher.isIgnored('package-lock.json', false), false);
    assert.equal(negatedMatcher.isIgnored('yarn.lock', false), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
