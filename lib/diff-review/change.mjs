// Reads one change through git: the working tree against the point where its branch
// left the base. Committed and uncommitted work are both in it, so the files that the
// agents read are always the ones of the change.
//
// Source: https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/diff-review/build-packet.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: an ES module with the reading of the change and the diff budget. The head is
// always the working tree, the pipeline variables are left out, and the path rules are
// those of the audit.

import { closeSync } from 'node:fs';
import { REPO_DIR } from '../dossier/dossier.mjs';
import { ownsHistory } from '../project-id.mjs';
import safeGit from '../safe/safe-git.cjs';
import targetFiles from '../safe/target-files.cjs';
import { ALWAYS_REVIEW, roleOfPath } from '../unit-review/review-files.mjs';
import { visible } from '../unit-review/packets.mjs';

export const DIFF_BYTES = 160000;
const CONTEXT = 8; // unchanged lines around each hunk
const LIMITS = { git: 256 * 1024 * 1024, untracked: 500, untrackedBytes: 1024 * 1024 };
const BASES = ['origin/HEAD', 'origin/main', 'origin/master', 'main', 'master'];

// The output that parseDiff reads, whatever the user's configuration says.
const OUTPUT_CONFIG = [['core.quotepath', 'off'], ['color.ui', 'false'], ['color.diff', 'false'], ['diff.mnemonicPrefix', 'false'], ['diff.noprefix', 'false'],
  ['diff.relative', 'false'], ['diff.srcPrefix', 'a/'], ['diff.dstPrefix', 'b/']];
const PARTIAL_CLONE = /lazy fetching disabled|from promisor remote/;

export function gitOf(root) {
  return (args, { allowFail = false } = {}) => {
    try {
      return safeGit.gitTarget(root, args, {
        maxBuffer: LIMITS.git, stdio: ['ignore', 'pipe', 'pipe'], env: { LC_ALL: 'C', GIT_OPTIONAL_LOCKS: '0' }, config: OUTPUT_CONFIG,
      }).toString('utf8');
    } catch (error) {
      safeGit.rethrowRefused(error);
      const stderr = error.stderr?.toString('utf8').trim() ?? '';
      // Also with allowFail: a missing object is not a missing file.
      if (PARTIAL_CLONE.test(stderr)) throw new Error('the clone is partial (missing objects); use a full clone');
      if (allowFail) return null;
      throw new Error(`git ${args.slice(0, 2).join(' ')} failed: ${stderr.split('\n')[0] || error.message}`);
    }
  };
}

// Where the change starts: { ref, sha, from }.
export function resolveBase(root, { base = null, uncommitted = false } = {}) {
  if (!ownsHistory(root)) throw new Error('a change review needs a git repository');
  const git = gitOf(root);
  const commit = (ref) => git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { allowFail: true })?.trim() || null;
  const head = commit('HEAD');
  if (!head) throw new Error('the repository has no commit yet, so there is no change to compare; use audit');
  if (uncommitted) {
    if (base) throw new Error('--base and --uncommitted exclude each other');
    return { ref: 'HEAD', sha: head, from: head, head, shallow: false };
  }
  if (base !== null && !/^[^-\s][^\s]*$/.test(base)) throw new Error('--base must be a branch or a commit');
  for (const ref of base === null ? BASES : [base]) {
    const sha = commit(ref);
    if (!sha) continue;
    const merge = git(['merge-base', sha, 'HEAD'], { allowFail: true })?.trim();
    return { ref, sha, from: merge || sha, head, shallow: !merge };
  }
  throw new Error(base === null ? `no base branch found (tried ${BASES.join(', ')}); name it with --base` : `git does not know the base ${base}; fetch it first`);
}

// The text of a file at a commit, or null.
export const textAt = (root, commit, file) => gitOf(root)(['show', `${commit}:${file}`], { allowFail: true });

export function unquoteGitPath(value) {
  if (!value.startsWith('"')) return value;
  const bytes = [];
  const body = value.slice(1, value.endsWith('"') ? -1 : undefined);
  const simple = { n: 10, t: 9, r: 13, '"': 34, '\\': 92, a: 7, b: 8, f: 12, v: 11 };
  for (let i = 0; i < body.length; i += 1) {
    if (body[i] !== '\\') {
      const char = String.fromCodePoint(body.codePointAt(i));
      bytes.push(...Buffer.from(char, 'utf8'));
      i += char.length - 1;
      continue;
    }
    const next = body[i += 1];
    if (Object.hasOwn(simple, next)) bytes.push(simple[next]);
    else if (/[0-7]/.test(next)) {
      bytes.push(parseInt(body.slice(i, i + 3), 8));
      i += 2;
    } else bytes.push(...Buffer.from(next, 'utf8'));
  }
  return Buffer.from(bytes).toString('utf8');
}

// The path of a `diff --git` line when the two names are equal. A rename has its own lines.
function headerPath(rest) {
  const plain = /^a\/(.*) b\/\1$/.exec(rest);
  if (plain) return plain[1];
  const match = /^(?:"((?:[^"\\]|\\.)*)"|a\/(.*?)) (?:"((?:[^"\\]|\\.)*)"|b\/(.*))$/.exec(rest);
  if (!match) return null;
  const side = (quoted, bare, prefix) => {
    if (quoted === undefined) return bare;
    const name = unquoteGitPath(`"${quoted}"`);
    return name.startsWith(prefix) ? name.slice(prefix.length) : name;
  };
  const [oldName, newName] = [side(match[1], match[2], 'a/'), side(match[3], match[4], 'b/')];
  return oldName === newName ? oldName : null;
}

// Git prints a TAB after a path that holds a space and is not quoted.
const patchPath = (value) => (value.startsWith('"') ? unquoteGitPath(value) : value.replace(/\t$/, ''));

const newFile = (name) => ({ path: name, oldPath: name, status: 'modified', binary: false, link: false, mode: null, hunks: [], added: 0, deleted: 0 });

// Splits a unified diff into files with hunks and the number of each line as it is now.
export function parseDiff(text) {
  const files = [];
  let file = null;
  let hunk = null;
  let line = 0;
  for (const row of text.split('\n')) {
    if (row.startsWith('diff --git ')) {
      file = newFile(headerPath(row.slice(11)));
      files.push(file);
      hunk = null;
      continue;
    }
    if (!file) continue;
    const header = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(row);
    if (header) {
      line = Number(header[1]);
      hunk = { header: row, lines: [] };
      file.hunks.push(hunk);
      continue;
    }
    if (!hunk) {
      // Mode 120000: the file is a symbolic link, and its diff is the text of the link.
      if (/^(new file mode|new mode) 120000$/.test(row) || /^index \S+ 120000$/.test(row)) file.link = true;
      if (row.startsWith('new file mode')) Object.assign(file, { status: 'added', oldPath: null });
      else if (row.startsWith('deleted file mode')) file.status = 'deleted';
      else if (row.startsWith('rename from ')) Object.assign(file, { status: 'renamed', oldPath: unquoteGitPath(row.slice(12)) });
      else if (row.startsWith('rename to ')) file.path = unquoteGitPath(row.slice(10));
      else if (row.startsWith('Binary files ') || row.startsWith('GIT binary patch')) file.binary = true;
      else if (row.startsWith('--- ') && patchPath(row.slice(4)) !== '/dev/null') file.oldPath = patchPath(row.slice(4)).replace(/^a\//, '');
      else if (row.startsWith('+++ ') && patchPath(row.slice(4)) !== '/dev/null') file.path = patchPath(row.slice(4)).replace(/^b\//, '');
      else if (row.startsWith('old mode ')) file.mode = [row.slice(9).trim(), '?'];
      else if (row.startsWith('new mode ')) file.mode = [file.mode?.[0] ?? '?', row.slice(9).trim()];
      continue;
    }
    const sign = row[0];
    if (sign === '+') {
      hunk.lines.push({ sign, text: row.slice(1), n: line });
      line += 1;
      file.added += 1;
    } else if (sign === '-') {
      hunk.lines.push({ sign, text: row.slice(1), n: line });
      file.deleted += 1;
    } else if (sign === ' ') {
      hunk.lines.push({ sign, text: row.slice(1), n: line });
      line += 1;
    }
  }
  for (const item of files) item.path ??= item.oldPath;
  return files.filter((item) => item.path);
}

// The changed lines as they are now. A pure deletion counts as the line that follows it.
export function changedRanges(hunks) {
  const ranges = [];
  for (const { lines } of hunks) {
    let open = null;
    for (const { sign, n } of lines) {
      if (sign === ' ') open = null;
      else if (open) open[1] = Math.max(open[1], n);
      else {
        open = [Math.max(1, n), Math.max(1, n)];
        ranges.push(open);
      }
    }
  }
  return ranges;
}

// The bytes of a file of the project: { buffer } or { skip: reason }. No link is followed.
export function readBytes(root, name, maxBytes) {
  const opened = targetFiles.openTarget(root, name);
  if (opened.skip !== undefined) return opened;
  try {
    const { buffer, skip } = targetFiles.readOpen(opened.fd, opened.size, maxBytes);
    return skip === undefined ? { buffer } : { skip };
  } finally {
    closeSync(opened.fd);
  }
}

// A file that git does not track yet, as an added file. Null when it cannot be read.
function untrackedFile(root, name) {
  const file = { ...newFile(name), status: 'added', oldPath: null };
  const read = readBytes(root, name, LIMITS.untrackedBytes);
  if (read.skip !== undefined) {
    if (read.skip === targetFiles.SKIP_LINK) file.link = true;
    else if (!read.skip.startsWith('larger')) return null;
    file.unread = read.skip;
    return file;
  }
  if (read.buffer.subarray(0, 8000).includes(0)) return { ...file, binary: true };
  if (read.buffer.length === 0) return file;
  const lines = read.buffer.toString('utf8').split('\n');
  if (lines.at(-1) === '') lines.pop();
  file.added = lines.length;
  file.hunks.push({ header: `@@ -0,0 +1,${lines.length} @@`, lines: lines.map((text, index) => ({ sign: '+', text, n: index + 1 })) });
  return file;
}

// A file that its name does not select is reviewed too: the change is small, and a file
// of an unknown kind can still steer the project.
function roleOf(name, binary = false) {
  if (name === REPO_DIR || name.startsWith(`${REPO_DIR}/`)) return { review: false, reason: 'dossier' };
  if (binary) return { review: false, reason: 'binary' };
  const { review, reason } = roleOfPath(name);
  return review || reason === 'not code' ? { review: true } : { review: false, reason };
}

function classify(file) {
  const role = roleOf(file.path, file.binary);
  const old = file.status === 'renamed' ? roleOf(file.oldPath) : null;
  // Production code can be moved to a test or document path and still be used there, and
  // the move can hide a change of its content.
  const demoted = Boolean(old?.review && !role.review && !file.binary && role.reason !== 'dossier');
  const promoted = Boolean(old && role.review && (!old.review || (ALWAYS_REVIEW.test(file.path) && !ALWAYS_REVIEW.test(file.oldPath))));
  Object.assign(file, demoted ? { review: true } : role, { demoted, promoted });
  if (file.unread) Object.assign(file, { review: false, reason: file.unread });
  // Nothing to read: an empty file or a rename without a change of content.
  if (file.review && file.hunks.length === 0 && !file.mode && !promoted) Object.assign(file, { review: false, reason: 'no lines changed' });
  return file;
}

/**
 * The diff of one file in at most `max` characters. A hunk that does not fit is left out and a later
 * one that fits is still shown. When nothing is shown yet, the start of the first hunk is (one large new file).
 */
function renderFile(file, max) {
  const head = [`--- ${file.status === 'added' ? '/dev/null' : `a/${visible(file.oldPath)}`}`, `+++ ${file.status === 'deleted' ? '/dev/null' : `b/${visible(file.path)}`}`];
  if (file.status === 'renamed') head.unshift(`renamed from ${visible(file.oldPath)}`);
  const out = [...head];
  let size = head.join('\n').length;
  let shown = 0;
  let cut = false;
  const left = [];
  for (const { header, lines: body } of file.hunks) {
    if (cut) {
      left.push({ lines: body });
      continue;
    }
    const lines = [visible(header), ...body.map(({ sign, text, n }) => `${sign === '-' ? '      ' : `${String(n).padStart(5)} `}${sign}${visible(text.replace(/\r$/, ''))}`)];
    const length = lines.join('\n').length + 1;
    if (size + length <= max) {
      out.push(...lines);
      size += length;
      shown += 1;
      continue;
    }
    let keep = 0;
    if (shown === 0) {
      for (let total = size; keep < lines.length && total + lines[keep].length + 1 <= max; keep += 1) total += lines[keep].length + 1;
    }
    if (keep < 2) {
      left.push({ lines: body });
      continue;
    }
    out.push(...lines.slice(0, keep), `[The diff of this file stops here.]`);
    shown += 1;
    cut = true;
    left.push({ lines: body.slice(keep - 1) });
  }
  const missingLines = left.reduce((sum, { lines }) => sum + lines.filter(({ sign }) => sign !== ' ').length, 0);
  return { text: out, size, shown, missing: file.status === 'deleted' ? [] : changedRanges(left), missingLines };
}

// Puts the diffs into the budget. The smallest go first, so that one large file does not
// take the place of many, and one file gets at most half.
export function renderChange(files, maxBytes = DIFF_BYTES) {
  const review = files.filter((file) => file.review);
  const whole = new Map(review.map((file) => [file, renderFile(file, Infinity)]));
  const fits = [...whole.values()].reduce((sum, { size }) => sum + size, 0) <= maxBytes;
  let remaining = maxBytes;
  for (const file of [...review].sort((a, b) => whole.get(a).size - whole.get(b).size)) {
    const rendered = fits ? whole.get(file) : renderFile(file, Math.min(remaining, Math.max(20000, Math.floor(maxBytes / 2))));
    const empty = rendered.shown === 0 && file.hunks.length > 0;
    Object.assign(file, { rendered: empty ? null : rendered.text, missing: rendered.missing, missingLines: rendered.missingLines });
    if (!empty) remaining -= rendered.size;
  }
}

// Returns { base, files, warnings }. Every file says if a reviewer reads it, and why not.
export function readChange(root, options = {}) {
  const base = resolveBase(root, options);
  const git = gitOf(root);
  const warnings = [];
  if (base.shallow) warnings.push(`There is no common commit with ${base.ref} (a shallow clone?), so the change can include work of the base.`);
  const files = parseDiff(git(['diff', '-M', `-U${options.context ?? CONTEXT}`, base.from, '--']));
  // `git diff` does not list new files that nobody added.
  const untracked = git(['ls-files', '--others', '--exclude-standard', '-z']).split('\0').filter(Boolean);
  if (untracked.length > LIMITS.untracked) warnings.push(`${untracked.length} files are not tracked by git, and only the first ${LIMITS.untracked} are in the review.`);
  files.push(...untracked.slice(0, LIMITS.untracked).map((name) => untrackedFile(root, name)).filter(Boolean));
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  for (const file of files) {
    classify(file);
    file.ranges = file.status === 'deleted' ? [] : changedRanges(file.hunks);
  }
  const unread = files.filter((file) => file.unread);
  if (unread.length > 0) warnings.push(`Not read: ${unread.slice(0, 10).map((file) => `${visible(file.path)} (${file.unread})`).join(', ')}.`);
  renderChange(files, options.maxBytes);
  return { base, files, warnings };
}

export const inChange = (file, line) => file.ranges.some(([from, to]) => line >= from && line <= to);
