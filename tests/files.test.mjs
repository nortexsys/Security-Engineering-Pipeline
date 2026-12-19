import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { renameWithRetry, writeAtomic } from '../lib/files.mjs';
import { tempDir } from './helpers.mjs';

const fails = (code, times, then = () => {}) => {
  let calls = 0;
  const rename = (...args) => {
    calls += 1;
    if (calls <= times) throw Object.assign(new Error(code), { code });
    then(...args);
  };
  return { rename, calls: () => calls };
};

test('a file that another program holds for a moment is renamed at a later attempt', () => {
  const busy = fails('EPERM', 2);
  renameWithRetry('a', 'b', busy.rename);
  assert.equal(busy.calls(), 3);
});

test('another error is not retried, and the temporary file does not stay', (t) => {
  const temporary = path.join(tempDir(t), 'x.tmp');
  writeFileSync(temporary, 'x');
  const broken = fails('ENOSPC', 9);
  assert.throws(() => renameWithRetry(temporary, 'b', broken.rename), { code: 'ENOSPC' });
  assert.equal(broken.calls(), 1);
  assert.equal(existsSync(temporary), false);
});

test('an existing file is replaced', (t) => {
  const file = path.join(tempDir(t), 'folder', 'a.json');
  writeAtomic(file, 'one');
  writeAtomic(file, 'two');
  assert.equal(readFileSync(file, 'utf8'), 'two');
});
