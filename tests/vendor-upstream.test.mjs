import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const SCRIPT = fileURLToPath(new URL('../scripts/vendor-upstream.mjs', import.meta.url));

let tmp;
let origin;
let first;
let second;
let counter = 0;

const git = (...args) =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args], {
    cwd: origin,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();

function commit(content) {
  writeFileSync(path.join(origin, 'file.txt'), content);
  git('add', '.');
  git('commit', '--quiet', '-m', 'change');
  return git('rev-parse', 'HEAD');
}

// Runs the script against a fresh destination, or a given one.
function run(sha, dest = path.join(tmp, `dest-${counter++}`)) {
  const lock = path.join(tmp, `lock-${counter++}.json`);
  writeFileSync(lock, JSON.stringify({ sample: { url: origin, commit: sha } }));
  const result = spawnSync(process.execPath, [SCRIPT, '--lock', lock, '--dest', dest], { encoding: 'utf8' });
  return { ...result, dest, file: path.join(dest, 'sample', 'file.txt') };
}

before(() => {
  tmp = mkdtempSync(path.join(tmpdir(), 'sep-vendor-'));
  origin = path.join(tmp, 'origin');
  mkdirSync(origin);
  git('init', '--quiet');
  git('config', 'uploadpack.allowAnySHA1InWant', 'true');
  first = commit('one\n');
  second = commit('two\n');
});

after(() => rmSync(tmp, { recursive: true, force: true, maxRetries: 5 }));

test('checks out the pinned commit, not the latest, with its bytes intact', () => {
  const result = run(first);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(readFileSync(result.file, 'utf8'), 'one\n');
});

test('is idempotent and follows a changed pin', () => {
  const { dest, file } = run(first);
  const again = run(first, dest);
  assert.equal(again.status, 0, again.stderr);
  assert.match(again.stdout, /already pinned/);
  const moved = run(second, dest);
  assert.equal(moved.status, 0, moved.stderr);
  assert.equal(readFileSync(file, 'utf8'), 'two\n');
});

test('rejects a modified checkout without discarding the change', () => {
  const { dest, file } = run(first);
  writeFileSync(file, 'edited\n');
  for (const sha of [first, second]) {
    const result = run(sha, dest);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /local changes/);
    assert.equal(readFileSync(file, 'utf8'), 'edited\n');
  }
});

test('rejects a non-empty folder that is not a checkout', () => {
  const dest = path.join(tmp, 'occupied');
  mkdirSync(path.join(dest, 'sample'), { recursive: true });
  writeFileSync(path.join(dest, 'sample', 'mine.txt'), 'x');
  const result = run(first, dest);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /not a git checkout/);
});

test('fails on a missing commit and can be retried afterwards', () => {
  const failed = run('0'.repeat(40));
  assert.equal(failed.status, 1);
  const retry = run(first, failed.dest);
  assert.equal(retry.status, 0, retry.stderr);
});

test('rejects an abbreviated commit', () => {
  const result = run(first.slice(0, 7));
  assert.equal(result.status, 1);
  assert.match(result.stderr, /40-character SHA/);
});
