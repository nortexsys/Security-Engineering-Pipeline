// The benchmark cases of Cloudflare as git repositories with two commits.
//
// Adapted from https://github.com/cloudflare/security-audit-skill
//   bench/caselib.py at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: rewritten in Node.js, since the original needs Unix file locks; fetches only the
// commits of a case; the workspace has a branch for the base and one for the change.

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import path from 'node:path';

const IDENTITY = { NAME: 'bench', EMAIL: 'bench@localhost', DATE: '2026-01-01T00:00:00Z' };
const GIT_ENV = {
  ...Object.fromEntries(['AUTHOR', 'COMMITTER'].flatMap((who) => Object.entries(IDENTITY).map(([key, value]) => [`GIT_${who}_${key}`, value]))),
  GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0',
};
const CONFIG = ['core.autocrlf=false', 'core.longpaths=true', 'core.symlinks=false', 'gc.auto=0', 'maintenance.auto=false', 'advice.detachedHead=false'];
// Files that the reviewing agent would take as its own instructions.
const AGENT_FILES = ['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', 'GEMINI.md', '.claude', '.cursor', '.cursorrules', '.github/copilot-instructions.md', '.mcp.json'];
const SHA = /^[0-9a-f]{40}$/;
export const VULNERABLE = ['intro', 'added', 'regress'];

export function git(args, { cwd, env = {}, input } = {}) {
  return execFileSync('git', [...CONFIG.flatMap((item) => ['-c', item]), ...args], {
    cwd, input, env: { ...process.env, ...GIT_ENV, ...env }, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
  });
}

export function loadCases(dir, ids = null) {
  const cases = readdirSync(dir).filter((name) => name.endsWith('.json')).sort().map((name) => JSON.parse(readFileSync(path.join(dir, name), 'utf8')));
  if (!ids) return cases;
  return ids.map((id) => cases.find((item) => item.id === id) ?? (() => { throw new Error(`unknown case ${id}`); })());
}

const spec = (value) => (typeof value === 'string' ? { commit: value } : value);

export function commitsOf(item) {
  const all = [item.base, item.head].map(spec).flatMap(({ commit, overlay_from: overlay }) => [commit, overlay]).filter(Boolean);
  for (const sha of all) if (!SHA.test(sha)) throw new Error(`${item.id}: invalid commit ${sha}`);
  return [...new Set(all)];
}

// A bare repository that holds only the commits of the cases.
export function fetchCase(item, cache, url = `https://github.com/${item.repo}.git`) {
  const dir = path.join(cache, item.repo.replace('/', '__'));
  if (!existsSync(path.join(dir, 'HEAD'))) {
    mkdirSync(dir, { recursive: true });
    git(['init', '--quiet', '--bare', '.'], { cwd: dir });
    git(['remote', 'add', 'origin', url], { cwd: dir });
  }
  for (const sha of commitsOf(item)) {
    const name = `refs/bench/commits/${sha}`;
    try {
      git(['rev-parse', '--verify', '--quiet', name], { cwd: dir });
    } catch {
      git(['fetch', '--quiet', '--no-tags', '--depth=1', 'origin', `${sha}:${name}`], { cwd: dir });
    }
  }
  return dir;
}

function tree(dir, value) {
  const { commit, overlay_from: from, overlay_paths: paths = [], remove_paths: removed = [], inject } = spec(value);
  if (inject?.length) throw new Error('cases with injected text are not supported');
  const temporary = mkdtempSync(path.join(dir, 'index-'));
  const env = { GIT_INDEX_FILE: path.join(temporary, 'index'), GIT_LITERAL_PATHSPECS: '1', GIT_DIR: dir, GIT_WORK_TREE: temporary };
  const run = (args, input) => git(args, { cwd: temporary, env, input });
  try {
    run(['read-tree', commit]);
    const drop = [...removed];
    const add = [];
    for (const name of paths) {
      const row = run(['ls-tree', from, '--', name]).trim();
      if (row) add.push(row.split('\t')[0].replace(/ \w+ /, ' ') + `\t${name}`);
      else drop.push(name);
    }
    drop.push(...run(['ls-files', '-z', '--', ...AGENT_FILES]).split('\0').filter(Boolean));
    // A submodule has no content here.
    drop.push(...run(['ls-files', '-s', '-z']).split('\0').filter((row) => row.startsWith('160000 ')).map((row) => row.slice(row.indexOf('\t') + 1)));
    if (drop.length > 0) run(['update-index', '--force-remove', '-z', '--stdin'], `${drop.join('\0')}\0`);
    if (add.length > 0) run(['update-index', '-z', '--index-info'], `${add.join('\0')}\0`);
    return run(['write-tree']).trim();
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}

// Branch `main` and tag `base` are the base. Branch `change`, checked out, and tag `head` are the change.
export function makeWorkspace(item, dir, dest) {
  const [base, head] = [item.base, item.head].map((value) => tree(dir, value));
  const first = git(['commit-tree', base, '-m', 'base'], { cwd: dir }).trim();
  const second = git(['commit-tree', head, '-p', first, '-m', 'change'], { cwd: dir }).trim();
  git(['update-ref', `refs/bench/cases/${item.id}`, second], { cwd: dir });
  mkdirSync(dest, { recursive: true });
  git(['init', '--quiet', '-b', 'change', '.'], { cwd: dest });
  for (const config of CONFIG.slice(0, 5)) git(['config', ...config.split('=')], { cwd: dest });
  git(['fetch', '--quiet', '--no-tags', '--depth=2', dir, `refs/bench/cases/${item.id}:refs/tags/head`], { cwd: dest });
  git(['tag', 'base', first], { cwd: dest });
  git(['branch', 'main', first], { cwd: dest });
  git(['checkout', '--quiet', '-B', 'change', 'head'], { cwd: dest });
  return dest;
}
