// Stable project id, derived from the normalized git remote so that every clone
// of a repository shares one id. Credentials in the URL are never kept.

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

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

export function projectId(dir, home = homedir()) {
  const git = (...args) => {
    try {
      return execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    } catch {
      return '';
    }
  };
  let root = realPath(git('rev-parse', '--show-toplevel') || dir);
  // A repository at the user's home folder (dotfiles, or created by mistake) does
  // not own the projects below it.
  if (root === realPath(home) && realPath(dir) !== root) {
    root = realPath(dir);
  } else {
    const id = normalizeRemote(git('config', '--get', 'remote.origin.url'));
    if (id) return id;
  }
  const hash = createHash('sha256').update(root).digest('hex').slice(0, 8);
  return `local/${path.basename(root).toLowerCase() || 'root'}-${hash}`;
}
