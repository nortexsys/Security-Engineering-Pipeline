// Per-session state: the runs opened in a Claude Code session, and which model
// responses are already in the log. Hooks may run at the same time, so every
// change goes through a lock.

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { ensureHome, withLock, writeAtomic } from '../files.mjs';

function stateFile(home, sessionId) {
  if (!/^[A-Za-z0-9_-]+$/.test(sessionId ?? '')) throw new Error('invalid session id');
  return path.join(home, 'sessions', `${sessionId}.json`);
}

export const hasSession = (home, sessionId) => existsSync(stateFile(home, sessionId));

// The run that is open in a session, or null. Reads without the lock: the file is
// replaced atomically.
export function openRunOf(home, sessionId) {
  const file = stateFile(home, sessionId);
  if (!existsSync(file)) return null;
  return JSON.parse(readFileSync(file, 'utf8')).runs.find(({ ended }) => ended === null) ?? null;
}

// Calls change(state) under the lock and saves the result.
// state: { runs: [{ run_id, project, command, started, ended, closing, root?, dir? }],
//          agents: { [agentId]: { name, transcript, project, counted: [] } },
//          main: { counted: [] } }
export function updateSession(home, sessionId, change) {
  const file = stateFile(home, sessionId);
  ensureHome(home);
  return withLock(file, () => {
    const state = existsSync(file)
      ? JSON.parse(readFileSync(file, 'utf8'))
      : { runs: [], agents: {}, main: { counted: [] } };
    const result = change(state);
    writeAtomic(file, JSON.stringify(state));
    return result;
  });
}
