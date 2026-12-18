#!/usr/bin/env node
// Looks for secrets in the git history with gitleaks (DESIGN §9). A secret that was
// committed and later removed is still exposed until somebody revokes it.
//
// Usage: node lib/deterministic/history-secrets.mjs [--cwd <dir>]
//
// It uses no network. The results hold the rule, the place and the commit, never the
// value. They are not findings, because a finding needs a file and line of today.

import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { parseArgs, promisify } from 'node:util';
import { PLUGIN_ROOT, isMain } from '../paths.mjs';
import { ownsHistory, projectRoot } from '../project-id.mjs';
import safeGit from '../safe/safe-git.cjs';
import jsonSchema from '../validate/json-schema.cjs';
import { findProgram } from './tools.mjs';

const TIMEOUT_MS = 20 * 60 * 1000;
// gitleaks runs git itself, outside our safe wrapper. These settings of a repository
// can make git start a program or read other configuration.
const RUNS_PROGRAMS = /^(core\.(fsmonitor|sshcommand|pager|gitproxy|hookspath|worktree)|diff\.external|diff\..+\.(textconv|command)|filter\.|include\.|includeif\.|gpg\.|remote\..+\.(uploadpack|promisor|vcs)|extensions\.partialclone|credential\.)/i;

const execute = (program, args, options) => promisify(execFile)(program, args, options);
const clean = (text) => jsonSchema.escapeUnsafeDiagnosticCharacters(String(text ?? '')).slice(0, 300);

function unsafeSetting(root) {
  const out = safeGit.gitTarget(root, ['config', '--list', '--show-scope', '-z'], {}).toString('utf8').split('\0');
  for (let index = 0; index + 1 < out.length; index += 2) {
    const key = out[index + 1].split('\n')[0];
    if ((out[index] === 'local' || out[index] === 'worktree') && RUNS_PROGRAMS.test(key)) return key;
  }
  return null;
}

// Returns { status: 'ok' | 'missing' | 'skipped' | 'failed', reason?, secrets }.
// secrets: [{ rule, file, commit, date, commits, in_current_files }], one per rule and file.
export async function historySecrets(root, { current = [], find = findProgram, exec = execute } = {}) {
  const none = (status, reason) => ({ status, reason, secrets: [] });
  const program = find('gitleaks');
  if (!program) return none('missing', 'gitleaks is not installed.');
  try {
    if (!ownsHistory(root)) return none('skipped', 'The project has no git repository of its own.');
    if (Number(safeGit.gitTarget(root, ['rev-list', '--count', '--all'], {}).toString()) === 0) return none('skipped', 'There is no git history.');
    const setting = unsafeSetting(root);
    if (setting) return none('skipped', `The git configuration of the project sets ${clean(setting)}, which could make git run a program.`);
  } catch (error) {
    return none('skipped', `The git history could not be read safely: ${clean(error.message)}`);
  }
  const folder = mkdtempSync(path.join(tmpdir(), 'sep-history-'));
  try {
    const report = path.join(folder, 'report.json');
    await exec(program, ['git', root, '--config', path.join(PLUGIN_ROOT, 'lib', 'deterministic', 'gitleaks.toml'), '--gitleaks-ignore-path', folder,
      '--redact', '--ignore-gitleaks-allow', '--no-banner', '--log-level', 'error', '--exit-code', '0', '--report-format', 'json', '--report-path', report], {
      cwd: folder,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_NO_LAZY_FETCH: '1', GIT_OPTIONAL_LOCKS: '0' },
      timeout: TIMEOUT_MS, maxBuffer: 64 * 1024 * 1024, windowsHide: true,
    });
    const places = new Map();
    for (const { RuleID, File, Commit, Date: date } of JSON.parse(readFileSync(report, 'utf8'))) {
      const key = `${RuleID}\n${File}`;
      const entry = places.get(key) ?? { rule: clean(RuleID), file: clean(File), commit: '', date: '', commits: new Set() };
      entry.commits.add(Commit);
      // The last commit that shows it is the easiest to find.
      if (date >= entry.date) Object.assign(entry, { commit: clean(Commit).slice(0, 12), date: clean(date).slice(0, 10), full: date });
      places.set(key, entry);
    }
    const today = new Set(current.map(({ file }) => file));
    const secrets = [...places.values()].map(({ commits, full, ...entry }) => ({ ...entry, commits: commits.size, in_current_files: today.has(entry.file) }))
      .sort((a, b) => Number(a.in_current_files) - Number(b.in_current_files) || (a.date < b.date ? 1 : -1));
    const shallow = safeGit.gitTarget(root, ['rev-parse', '--is-shallow-repository'], {}).toString().trim() === 'true';
    return { status: 'ok', ...(shallow ? { reason: 'The clone is shallow: only the fetched commits were searched.' } : {}), secrets };
  } catch (error) {
    return none('failed', clean(String(error.stderr ?? '').trim().split(/\r?\n/).at(-1) || error.message));
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

if (isMain(import.meta.url)) {
  const { values } = parseArgs({ options: { cwd: { type: 'string' } } });
  console.log(JSON.stringify(await historySecrets(projectRoot(values.cwd ?? process.cwd())), null, 2));
}
