import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { normalizeRemote, projectId } from '../lib/project-id.mjs';
import { tempDir } from './helpers.mjs';

test('all forms of one remote give one id, without credentials', () => {
  for (const remote of [
    'https://github.com/Owner/Repo.git',
    'https://user:secret@github.com/owner/repo',
    'git@github.com:owner/repo.git',
    'ssh://git@github.com/owner/repo.git/',
  ]) {
    assert.equal(normalizeRemote(remote), 'github.com/owner/repo', remote);
  }
});

test('local paths are not remotes', () => {
  for (const remote of ['C:\\work\\repo', 'C:/work/repo', '/srv/repo.git', '../repo', '', 'file:///srv/repo']) {
    assert.equal(normalizeRemote(remote), null, remote);
  }
});

test('uses the remote, or a stable local id without one', (t) => {
  const dir = realpathSync(tempDir(t));
  const local = projectId(dir);
  assert.match(local, /^local\/sep-test-\w+-[0-9a-f]{8}$/i);
  assert.equal(projectId(dir), local);
  execFileSync('git', ['init', '--quiet', dir]);
  execFileSync('git', ['-C', dir, 'remote', 'add', 'origin', 'https://example.com/a/b.git']);
  assert.equal(projectId(dir), 'example.com/a/b');

  const project = path.join(dir, 'project');
  mkdirSync(project);
  assert.equal(projectId(project), 'example.com/a/b');
  assert.match(projectId(project, dir), /^local\/project-/, 'a repository at the home folder is ignored');
});
