// Stable project id, derived from the normalized git remote so that every clone
// of a repository shares one id. Credentials in the URL are never kept.

import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import safeGit from './safe/safe-git.cjs';

const { gitTarget, rethrowRefused } = safeGit;

export function normalizeRemote(remote) {
  const value = String(remote).trim();
  let host;
  let repo;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
    let url;
    try {
      url = new URL(value);
    } catch {
      return null;
    }
    ({ host } = url);
    repo = url.pathname;
  } else {
    // scp-like form: [user@]host:path. A single letter before ":" is a Windows drive.
    const match = /^(?:[^@/\\]+@)?([^:/\\]{2,}):(.+)$/.exec(value);
    if (!match) return null;
    [, host, repo] = match;
  }
  repo = repo.replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '');
  return host && repo ? `${host}/${repo}`.toLowerCase() : null;
}

// One spelling per folder: resolves symlinks and Windows short names (RUNNER~1).
function realPath(dir) {
  try {
    return realpathSync.native(dir);
  } catch {
    return path.resolve(dir);
  }
}

// git output, or '' when git fails. gitTarget keeps the repository's own
// configuration from running programs, and refuses a moved work tree.
function git(dir, ...args) {
  try {
    return gitTarget(dir, args).toString('utf8').trim();
  } catch (error) {
    rethrowRefused(error);
    return '';
  }
}

// The folder of the project. A repository at the user's home folder (dotfiles, or
// created by mistake) does not own the projects below it.
export function projectRoot(dir, home = homedir()) {
  const own = realPath(dir);
  const top = git(dir, 'rev-parse', '--show-toplevel');
  if (!top) return own;
  const root = realPath(top);
  return root === realPath(home) && own !== root ? own : root;
}

// False when the project sits inside another repository, whose history is not its own.
export function ownsHistory(root) {
  const top = git(root, 'rev-parse', '--show-toplevel');
  return top !== '' && realPath(top) === realPath(root);
}

export function projectId(dir, home = homedir()) {
  const root = projectRoot(dir, home);
  const top = git(dir, 'rev-parse', '--show-toplevel');
  const id = top && realPath(top) === root ? normalizeRemote(git(dir, 'config', '--get', 'remote.origin.url')) : null;
  if (id) return id;
  const hash = createHash('sha256').update(root).digest('hex').slice(0, 8);
  return `local/${path.basename(root).toLowerCase() || 'root'}-${hash}`;
}
