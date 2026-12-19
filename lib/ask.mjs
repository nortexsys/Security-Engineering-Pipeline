#!/usr/bin/env node
// Prints what the dossier knows about some files or folders of the project, for one security
// question (DESIGN §4). It also opens a run, so that the usage log counts the answer.
//
// Usage: node lib/ask.mjs --session <id> [--cwd <dir>] [<path>]...

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { knowledge, readThreatModel } from './audit.mjs';
import { contentHash, loadBaseline } from './baseline.mjs';
import { isSetUp, locate } from './dossier/dossier.mjs';
import { loadFindings } from './findings.mjs';
import { openRunOf } from './ledger/session.mjs';
import { isMain, sepHome } from './paths.mjs';
import { closeRun, openRun } from './run-context.mjs';
import { END_MARKER, MARKER, SEVERITIES, records, threatModelSection } from './unit-review/packets.mjs';

const SHOWN = 30;

// The paths as the dossier names them: relative to the project, with "/". The root is a
// real path, and the folder can be reached by a link or, on Windows, by a short name.
function projectPaths(root, cwd, paths) {
  const real = (file) => (existsSync(file) ? realpathSync.native(file) : file);
  const base = real(cwd);
  return paths.map((item) => {
    const relative = path.relative(root, real(path.resolve(base, item)));
    if (relative === '') return '.';
    if (relative.split(path.sep)[0] === '..' || path.isAbsolute(relative)) throw new Error(`${item} is outside the project`);
    return relative.split(path.sep).join('/');
  });
}

const touches = (file, names) => names.length === 0 || names.some((name) => name === '.' || file === name || file.startsWith(`${name}/`));
const severity = (finding) => finding.verification?.severity ?? finding.severity;

export function context({ cwd = process.cwd(), home = sepHome(), paths = [] }) {
  const dossier = locate(cwd, home);
  if (!isSetUp(dossier)) return ['This project has no dossier, so there is no threat model, map or finding to use.'].join('\n');
  const names = projectPaths(dossier.root, cwd, paths);
  const baseline = loadBaseline(dossier);
  const audited = Object.entries(baseline?.files ?? {}).filter(([file]) => touches(file, names));
  const changed = audited.filter(([file, { blob }]) => contentHash(dossier.root, file) !== blob);
  const mapFile = knowledge(dossier, 'map.json');
  const map = existsSync(mapFile) ? JSON.parse(readFileSync(mapFile, 'utf8')).map : null;
  const near = (item) => names.length === 0 || names.some((name) => name === '.' || touches(name, [item]) || touches(item, [name]));
  const findings = loadFindings(dossier).filter(({ file, status }) => status !== 'fixed' && touches(file, names))
    .sort((a, b) => SEVERITIES.indexOf(severity(a)) - SEVERITIES.indexOf(severity(b)));
  return [
    MARKER, '',
    ...threatModelSection(readThreatModel(dossier), names),
    '## Last audit', '',
    baseline ? `Commit ${baseline.commit ?? 'unknown'}. It read ${audited.length} file(s) here; ${changed.length} of them changed since.` : 'No audit has finished.', '',
    ...(map ? ['## Map', '', ...records([{
      id: 'project', summary: map.summary, trust_boundaries: map.trust_boundaries,
      components: (map.components ?? []).filter((item) => near(item.path.replace(/\/+$/, ''))), entry_points: (map.entry_points ?? []).filter(({ file }) => near(file)),
    }]), ''] : []),
    '## Findings', '',
    ...(findings.length === 0 ? ['None recorded here. That is not proof that the code is safe.'] : records(findings.slice(0, SHOWN).map((finding) => ({
      id: finding.id, title: finding.title, place: `${finding.file}:${finding.line}`, severity: severity(finding), status: finding.status,
      verdict: finding.verification?.verdict ?? 'not verified', reason: finding.verification?.reason, missing_control: finding.missing_control, fix: finding.fix,
    })))),
    ...(findings.length > SHOWN ? [`${findings.length - SHOWN} more are not shown.`] : []), '',
    END_MARKER,
  ].join('\n');
}

// The run ends with the current turn. A review that is open keeps its run.
export function logAnswer({ session, cwd = process.cwd(), home = sepHome() }) {
  const open = openRunOf(home, session);
  if (open?.dir && !open.closing) return false;
  openRun({ session, command: 'ask', cwd, home });
  closeRun({ session, home });
  return true;
}

if (isMain(import.meta.url)) {
  try {
    const { values, positionals } = parseArgs({ allowPositionals: true, options: { session: { type: 'string' }, cwd: { type: 'string' } } });
    if (!values.session) throw new Error('usage: ask.mjs --session <id> [<path>]...');
    const text = context({ cwd: values.cwd, paths: positionals });
    logAnswer(values);
    console.log(text);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
