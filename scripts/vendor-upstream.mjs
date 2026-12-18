#!/usr/bin/env node
// Fetches the upstream sources at the commits pinned in upstream.lock.json into
// upstream/ (git-ignored, read-only reference) and verifies each checkout.
//
// Usage: node scripts/vendor-upstream.mjs [--lock <file>] [--dest <dir>]

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Variables that would point git at another repository, e.g. when run from a git hook.
const env = { ...process.env, GIT_TERMINAL_PROMPT: '0' };
for (const name of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) {
  delete env[name];
}

function git(dir, ...args) {
  // --git-dir is explicit so git never walks up and operates on a parent repository.
  const argv = [`--git-dir=${path.join(dir, '.git')}`, `--work-tree=${dir}`, ...args];
  try {
    return execFileSync('git', argv, { cwd: dir, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch (error) {
    const detail = String(error.stderr || error.message).trim();
    throw new Error(`git ${args[0]} failed in ${dir}: ${detail}`);
  }
}

function readLock(file) {
  const sources = Object.entries(JSON.parse(readFileSync(file, 'utf8')));
  if (sources.length === 0) throw new Error(`${file} lists no sources`);
  for (const [name, source] of sources) {
    if (!/^[a-z0-9][a-z0-9-]*$/.test(name)) throw new Error(`invalid source name "${name}"`);
    if (typeof source?.url !== 'string' || source.url === '' || source.url.startsWith('-')) {
      throw new Error(`${name}: invalid url`);
    }
    if (!/^[0-9a-f]{40}$/.test(source.commit ?? '')) {
      throw new Error(`${name}: commit must be a full 40-character SHA`);
    }
  }
  return sources;
}

function head(dir) {
  try {
    return git(dir, 'rev-parse', '--verify', 'HEAD');
  } catch {
    return null; // initialized, but an earlier fetch did not complete
  }
}

function vendor(name, { url, commit }, dest) {
  const dir = path.join(dest, name);
  mkdirSync(dir, { recursive: true });

  if (!existsSync(path.join(dir, '.git'))) {
    if (readdirSync(dir).length > 0) {
      throw new Error(`${dir} is not empty and is not a git checkout; remove it and run again`);
    }
    git(dir, 'init', '--quiet');
  }
  // Keep upstream bytes intact on Windows, and allow its long paths.
  git(dir, 'config', 'core.autocrlf', 'false');
  git(dir, 'config', 'core.longpaths', 'true');

  const assertClean = () => {
    if (git(dir, 'status', '--porcelain') !== '') {
      throw new Error(`${dir} has local changes; upstream/ is read-only. Remove it and run again`);
    }
  };

  let state = 'already pinned';
  if (head(dir) !== commit) {
    if (head(dir) !== null) assertClean();
    git(dir, 'fetch', '--quiet', '--no-tags', '--depth', '1', url, commit);
    git(dir, 'checkout', '--quiet', '--detach', commit);
    state = 'fetched';
  }

  const actual = head(dir);
  if (actual !== commit) throw new Error(`expected commit ${commit}, found ${actual}`);
  assertClean();
  return state;
}

try {
  const { values } = parseArgs({ options: { lock: { type: 'string' }, dest: { type: 'string' } } });
  const sources = readLock(path.resolve(values.lock ?? path.join(ROOT, 'upstream.lock.json')));
  const dest = path.resolve(values.dest ?? path.join(ROOT, 'upstream'));
  for (const [name, source] of sources) {
    try {
      console.log(`${name}: ${vendor(name, source, dest)} at ${source.commit}`);
    } catch (error) {
      console.error(`${name}: ${error.message}`);
      process.exitCode = 1;
    }
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
