// The files of a project as git sees them.

import safeGit from './safe/safe-git.cjs';

// Tracked files and new files that are not ignored, relative to root, or null when
// root is not a git repository. A repository whose git configuration could run a
// program is refused with an error.
export function gitFiles(root) {
  try {
    const out = safeGit.gitTarget(root, ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { maxBuffer: 256 * 1024 * 1024 });
    return out.toString('utf8').split('\0').filter(Boolean);
  } catch (error) {
    safeGit.rethrowRefused(error);
    return null;
  }
}
