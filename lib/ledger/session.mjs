// Per-session state: the runs opened in a Claude Code session, and which model
// responses are already in the log. Hooks may run at the same time, so every
// change goes through a lock.

import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const LOCK_STALE_MS = 30_000;
const LOCK_WAIT_MS = 8_000;

export const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function stateFile(home, sessionId) {
  if (!/^[A-Za-z0-9_-]+$/.test(sessionId ?? '')) throw new Error('invalid session id');
  return path.join(home, 'sessions', `${sessionId}.json`);
}

export const hasSession = (home, sessionId) => existsSync(stateFile(home, sessionId));

function lock(dir) {
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    try {
      mkdirSync(dir);
      return;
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
}

// Calls change(state) under the lock and saves the result.
// state: { runs: [{ run_id, project, command, started, ended, closing }],
//          agents: { [agentId]: { name, transcript, project, counted: [] } },
//          main: { counted: [] } }
export function updateSession(home, sessionId, change) {
  const file = stateFile(home, sessionId);
  mkdirSync(path.dirname(file), { recursive: true });
  lock(`${file}.lock`);
  try {
    const state = existsSync(file)
      ? JSON.parse(readFileSync(file, 'utf8'))
      : { runs: [], agents: {}, main: { counted: [] } };
    const result = change(state);
    writeFileSync(`${file}.tmp`, JSON.stringify(state));
    renameSync(`${file}.tmp`, file);
    return result;
  } finally {
    rmSync(`${file}.lock`, { recursive: true, force: true });
  }
}
