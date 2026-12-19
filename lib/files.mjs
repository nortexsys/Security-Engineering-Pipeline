// Writing shared state: a private data folder, atomic writes and a lock.

import { existsSync, mkdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const LOCK_STALE_MS = 30_000;
const LOCK_WAIT_MS = 8_000;
const RENAME_TRIES = 8;

export const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

// Creates the data folder. It ignores itself in git, because it may sit inside a
// repository (a home folder under version control) and holds unfixed findings.
export function ensureHome(home) {
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const ignore = path.join(home, '.gitignore');
  if (!existsSync(ignore)) writeFileSync(ignore, '*\n');
}

// On Windows another program, such as an antivirus, can hold a file open for a moment.
export function renameWithRetry(from, to, rename = renameSync) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      rename(from, to);
      return;
    } catch (error) {
      if (!['EPERM', 'EACCES', 'EBUSY'].includes(error.code) || attempt === RENAME_TRIES) {
        rmSync(from, { force: true });
        throw error;
      }
      sleep(10 * 2 ** attempt); // about 2.5 seconds in all
    }
  }
}

export function writeAtomic(file, text) {
  mkdirSync(path.dirname(file), { recursive: true });
  const temporary = `${file}.${process.pid}.tmp`;
  writeFileSync(temporary, text);
  renameWithRetry(temporary, file);
}

export const writeJson = (file, value) => writeAtomic(file, `${JSON.stringify(value, null, 2)}\n`);

export function withLock(file, action) {
  const dir = `${file}.lock`;
  const deadline = Date.now() + LOCK_WAIT_MS;
  mkdirSync(path.dirname(file), { recursive: true });
  for (;;) {
    try {
      mkdirSync(dir);
      break;
    } catch (error) {
      // Windows reports EPERM while another process is removing the folder.
      if (error.code !== 'EEXIST' && error.code !== 'EPERM') throw error;
    }
    try {
      if (Date.now() - statSync(dir).mtimeMs > LOCK_STALE_MS) rmSync(dir, { recursive: true, force: true });
    } catch {
      // released in the meantime
    }
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${dir}`);
    sleep(25);
  }
  try {
    return action();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
