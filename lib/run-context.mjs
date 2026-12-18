#!/usr/bin/env node
// Opens and closes the run marker that ties usage to a command (DESIGN §6).
//
// Usage: node lib/run-context.mjs open --session <id> --command <name> [--cwd <dir>]
//        node lib/run-context.mjs close --session <id>

import { parseArgs } from 'node:util';
import { localTimestamp } from './ledger/ledger.mjs';
import { updateSession } from './ledger/session.mjs';
import { isMain, sepHome } from './paths.mjs';
import { projectId, projectRoot } from './project-id.mjs';

// dir: the run folder, when the agents of the run work from packets (lib/access.mjs).
export function openRun({ session, command, cwd = process.cwd(), home = sepHome(), now = new Date(), dir = null }) {
  if (!/^[a-z][a-z-]*$/.test(command ?? '')) throw new Error('--command must be a command name, e.g. audit');
  const [date, time] = localTimestamp(now).slice(0, 19).replace(/[-:]/g, '').split('T');
  const project = projectId(cwd);
  return updateSession(home, session, (state) => {
    // A run that was never closed ends where the next one starts.
    for (const run of state.runs) run.ended ??= now.getTime() - 1;
    let id = `r-${date}-${time}-${command}`;
    if (state.runs.some((run) => run.run_id === id)) id += `-${state.runs.length + 1}`;
    const run = { run_id: id, project, command, started: now.getTime(), ended: null, closing: false, ...(dir ? { root: projectRoot(cwd), dir: dir(id) } : {}) };
    state.runs.push(run);
    return run;
  });
}

// The run stays open until the current turn ends, so its last response is counted.
export function closeRun({ session, home = sepHome() }) {
  return updateSession(home, session, (state) => {
    const run = state.runs.find(({ ended }) => ended === null);
    if (!run) throw new Error('no run is open in this session');
    run.closing = true;
    return run;
  });
}

if (isMain(import.meta.url)) {
  try {
    const { values, positionals } = parseArgs({
      allowPositionals: true,
      options: { session: { type: 'string' }, command: { type: 'string' }, cwd: { type: 'string' } },
    });
    const action = { open: openRun, close: closeRun }[positionals[0]];
    if (!action) throw new Error('use "open" or "close"');
    console.log(action(values).run_id);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
