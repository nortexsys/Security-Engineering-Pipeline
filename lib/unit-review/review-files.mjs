// Decides which files of a project an audit reads, and divides them into units.
//
// Source: https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/{unit-review/plan-units,diff-review/build-packet}.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: an ES module with the path rules, the checks of each file and the division
// into units. Symbolic links are never followed, so there is no option for them.

import { createHash } from 'node:crypto';
import { closeSync, lstatSync, readSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { REPO_DIR } from '../dossier/dossier.mjs';
import { gitFiles } from '../git-files.mjs';
import safeGit from '../safe/safe-git.cjs';
import targetFiles from '../safe/target-files.cjs';

export const UNIT_LIMITS = Object.freeze({ files: 12, bytes: 96000 });
const DATA_FILE_BYTES = 32000; // a larger configuration or data file is not reviewed
const MEAN_LINE_LENGTH = 400; // above this a file is generated or minified
const READ_BYTES = 100 * 1024 * 1024;
const WALK_FILES = 200000;

const SKIP_RULES = [
  ["lockfile", /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock|poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock|flake\.lock|mix\.lock|packages\.lock\.json|gradle\.lockfile|pubspec\.lock|Podfile\.lock)$/],
  // `external` is a common name for first-party code below the top level.
  ["vendored", /(^|\/)(vendor|vendors|node_modules|third_party|third-party|thirdparty|bower_components)\/|^external\//],
  ["generated", /(\.min\.(js|css)|\.map|\.pb\.go|_pb2(_grpc)?\.py|\.pb\.(cc|h)|\.generated\.[a-z]+|\.g\.dart|\.snap)$|(^|\/)(__snapshots__|__generated__|generated|dist|\.yarn)\//],
  ["binary", /\.(png|jpe?g|gif|webp|ico|bmp|tiff?|pdf|woff2?|ttf|otf|eot|mp[34]|mov|avi|wav|ogg|zip|gz|tgz|bz2|xz|7z|jar|war|class|so|dylib|dll|exe|bin|wasm|pyc|o|a|keystore|jks)$/i],
  ["translation", /\.(po|pot|xlf|xliff|resx)$/i],
];
// Test and document paths. The directory names ignore case. The file-name suffixes do not: `FooTest.java`
// is a test, and `Contest.java`, `Audit.kt`, and `edit.php` are source files.
const TEST_DIR = /(^|\/)(tests?|__tests__|testing|testdata|test-data|fixtures|e2e|integration-tests?|test-fixtures|testsuite|src\/test)(\/|$)/i;
// A `spec` directory holds tests in some ecosystems and API descriptions in others.
const SPEC_DIR = /(^|\/)specs?\//i;
const SPEC_DATA = /\.(ya?ml|json|proto|graphql|wsdl|xsd)$/i;
const TEST_FILE = new RegExp(
  "(_test\\.(go|py|rb|rs|exs?|c|cc|cpp|dart)|_spec\\.rb|\\.(test|spec)\\.[cm]?[jt]sx?|(^|/)test_[^/]+\\.py|(^|/)conftest\\.py" +
  "|Tests?\\.(java|kt|kts|scala|groovy|php|cs|swift)|Spec\\.(kt|scala|groovy|php)|Suite\\.(java|kt|scala)|[a-z0-9]IT\\.(java|kt))$");
const DOC_DIR = /^(docs?|documentation)\/|(^|\/)(changelog\.d|\.changeset|\.changes|releasenotes|src\/changes)\//i;
const DOC_FILE = new RegExp(
  // Upper case: a project document with any suffix (`LICENSE-MIT`, `CHANGELOG.old`).
  "(^|/)(CHANGELOG|CHANGES|HISTORY|NEWS|RELEASE[-_ ]?NOTES|UPGRADING|AUTHORS|CONTRIBUTORS|LICEN[SC]E|NOTICE|COPYING)([-_.][^/]*)?$" +
  // Any case: the same names without an extension.
  "|(^|/)([Cc]hange[Ll]og|[Cc]hanges|[Hh]istory|[Nn]ews|[Aa]uthors|[Cc]ontributors|[Ll]icen[sc]e|[Nn]otice|[Cc]opying)$" +
  "|\\.(md|mdx|markdown|rst|adoc|txt)$");
// Text files that steer an agent or a pipeline are reviewed even when they look like documentation.
// An issue template or a pull request template steers neither: it is documentation.
export const ALWAYS_REVIEW = /(^|\/)(\.github\/(?!(ISSUE_TEMPLATE|PULL_REQUEST_TEMPLATE)(\/|\.md$))|\.gitlab|\.claude\/|\.cursor|AGENTS\.md$|CLAUDE\.md$|GEMINI\.md$|SKILL\.md$|prompts?\/|(requirements|constraints)[^/]*\.txt$|CMakeLists\.txt$|robots\.txt$|security\.txt$|CODEOWNERS$)/i;

// Program text. A file with one of these extensions is reviewed at any size.
const CODE = new RegExp(
  "\\.(c|cc|cpp|cxx|h|hh|hpp|hxx|m|mm|cs|fs|vb|go|rs|java|kt|kts|scala|groovy|clj|cljs|swift|dart|js|jsx|cjs|mjs|ts|tsx|cts|mts" +
  "|vue|svelte|astro|py|pyx|rb|php|phtml|pl|pm|lua|ex|exs|erl|hrl|hs|ml|mli|nim|zig|jl|r|sol|vy|move|cairo|sh|bash|zsh|fish" +
  "|ps1|psm1|bat|cmd|sql|tf|hcl|rego|cue|nix|bzl|gradle|cmake|s|asm)$", "i");
// Templates, interface descriptions, and configuration. Reviewed up to LIMITS.dataFileBytes.
const CONFIG = new RegExp(
  "\\.(html?|xhtml|erb|ejs|hbs|handlebars|mustache|jinja2?|j2|twig|tpl|tmpl|liquid|pug|jade|haml|slim|jsp|jspx|cshtml|razor|aspx" +
  "|ya?ml|json5?|jsonc|toml|ini|conf|cfg|cnf|xml|plist|properties|env|proto|thrift|graphqls?|gql|avsc|service|socket|timer" +
  "|rules|policy|htaccess)$", "i");
const NAMED = /(^|\/)(Dockerfile|Containerfile|Makefile|GNUmakefile|Jenkinsfile|Vagrantfile|Rakefile|Gemfile|Procfile|Caddyfile|Tiltfile|Justfile|BUILD|WORKSPACE|\.env(\.[\w.-]+)?|\.npmrc|\.pypirc|nginx\.conf|sudoers|_headers|_redirects)(\.[\w.-]+)?$/;
const WALK_SKIP = new Set([".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".gradle", ".idea"]);
// A file that git-lfs did not replace with its content starts with this line.
const LFS_POINTER = Buffer.from("version https://git-lfs.github.com/spec/v1");
const SKIP_LFS = "Git LFS pointer";
const SKIP_SPARSE = "not in the worktree (sparse checkout)";
const GENERATED_HEAD = /(@generated|\bDO NOT EDIT\b|\bauto-?generated\b|\bgenerated by\b|\bcode generated\b)/i;

const byteOrder = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// What the name of a file says: { review: true, kind } or { review: false, reason }.
export function roleOfPath(file) {
  for (const [reason, pattern] of SKIP_RULES) if (pattern.test(file)) return { review: false, reason };
  if (!ALWAYS_REVIEW.test(file)) {
    if (TEST_DIR.test(file) || TEST_FILE.test(file) || (SPEC_DIR.test(file) && !SPEC_DATA.test(file))) return { review: false, reason: 'test' };
    if (DOC_DIR.test(file) || DOC_FILE.test(file)) return { review: false, reason: 'doc' };
  }
  if (CODE.test(file)) return { review: true, kind: 'code' };
  if (CONFIG.test(file) || NAMED.test(file) || ALWAYS_REVIEW.test(file)) return { review: true, kind: 'config' };
  return { review: false, reason: 'not code' };
}

const within = (file, folder) => folder === '.' || file === folder || file.startsWith(`${folder}/`);
const normal = (folder) => folder.replaceAll('\\', '/').replace(/^\.\//, '').replace(/\/+$/, '') || '.';

export function inScope(file, { scope = [], exclude = [] }) {
  return (scope.length === 0 || scope.map(normal).some((folder) => within(file, folder)))
    && !exclude.map(normal).some((folder) => within(file, folder));
}

// Every file of the project: what git knows, or a walk of the folder outside git. Our
// own half of the dossier is not part of the project.
export function listFiles(root) {
  const known = gitFiles(root);
  if (known?.length) return [...new Set(known)].filter((file) => !within(file, REPO_DIR));
  const files = [];
  const walk = (folder) => {
    for (const entry of readdirSync(path.join(root, folder), { withFileTypes: true })) {
      if (files.length >= WALK_FILES) return;
      const child = folder ? `${folder}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (!WALK_SKIP.has(entry.name)) walk(child);
      } else if (entry.isFile()) files.push(child);
    }
  };
  walk('');
  return files.filter((file) => !within(file, REPO_DIR));
}

// Reads one file and decides if a reviewer reads it.
function inspect(root, file, named) {
  const role = roleOfPath(file);
  const skip = (reason) => ({ path: file, review: false, reason });
  const stat = lstatSync(path.join(root, file), { throwIfNoEntry: false });
  if (!stat) return skip('not readable');
  if (!stat.isFile()) return skip(stat.isSymbolicLink() ? targetFiles.SKIP_LINK : 'not a file');
  // A script without an extension is code; any other file that its name does not select is not read.
  if (!role.review && (role.reason !== 'not code' || path.posix.basename(file).includes('.'))) return skip(role.reason);
  const opened = targetFiles.openTarget(root, file);
  if (opened.skip !== undefined) return skip(opened.skip);
  try {
    let { kind } = role;
    if (!role.review) {
      const head = Buffer.alloc(2);
      if (readSync(opened.fd, head, 0, 2, 0) < 2 || head.toString('latin1') !== '#!') return skip(role.reason);
      kind = 'code';
    }
    if (opened.size === 0) return skip('empty');
    // A file that the user names in the scope is reviewed whatever its size.
    if (kind === 'config' && !named && opened.size > DATA_FILE_BYTES) return skip('large data file');
    const { buffer, skip: unread } = targetFiles.readOpen(opened.fd, opened.size, READ_BYTES);
    if (unread !== undefined) return skip(unread);
    if (buffer.length <= 1024 && buffer.subarray(0, LFS_POINTER.length).equals(LFS_POINTER)) return skip(SKIP_LFS);
    if (buffer.subarray(0, 8000).includes(0)) return skip('binary');
    const lines = buffer.toString('utf8').split('\n');
    if (lines.at(-1) === '') lines.pop();
    if (buffer.length / Math.max(lines.length, 1) > MEAN_LINE_LENGTH) return skip('generated');
    if (GENERATED_HEAD.test(lines.slice(0, 5).join('\n'))) return skip('generated');
    const blob = createHash('sha1').update(`blob ${buffer.length}\0`).update(buffer).digest('hex');
    return { path: file, review: true, kind, bytes: buffer.length, lines: lines.length, blob, text: lines };
  } finally {
    closeSync(opened.fd);
  }
}

// The files that git tracks and a sparse checkout leaves out.
function sparseFiles(root) {
  try {
    const out = safeGit.gitTarget(root, ['ls-files', '-t', '-z'], { maxBuffer: 256 * 1024 * 1024 }).toString('utf8');
    return new Set(out.split('\0').filter((entry) => entry.startsWith('S ')).map((entry) => entry.slice(2)));
  } catch (error) {
    safeGit.rethrowRefused(error);
    return new Set();
  }
}

// Returns the files to review with their text, the others by reason, and what the
// checkout does not show. A file that declares itself generated is skipped, so the
// counts are part of the report: a project could use that to hide code.
export function readProject(root, { scope = [], exclude = [] } = {}) {
  const named = new Set(scope.map(normal));
  const sparse = sparseFiles(root);
  const files = [];
  const skipped = {};
  for (const file of listFiles(root).filter((name) => inScope(name, { scope, exclude })).sort(byteOrder)) {
    const record = inspect(root, file, named.has(file));
    if (record.reason === 'not readable' && sparse.has(file)) record.reason = SKIP_SPARSE;
    if (record.review) files.push(record);
    else (skipped[record.reason] ??= []).push(file);
  }
  const gaps = [];
  const gap = (reason, text) => {
    if (skipped[reason]) gaps.push(`${skipped[reason].length} file(s) ${text}`);
  };
  gap(SKIP_SPARSE, 'are tracked but not in the worktree (sparse checkout): nobody read them.');
  gap(SKIP_LFS, 'are Git LFS pointers and not the content: nobody read them.');
  gap(targetFiles.SKIP_LINK, 'are symbolic links: they were not followed.');
  gap('not readable', 'could not be read.');
  return { files, skipped, gaps };
}

// The files of one directory stay together. A small directory joins the unit before it
// when both fit. A directory that does not fit is cut, and a file above the byte limit
// is a unit alone.
export function makeUnits(files, { files: maxFiles, bytes: maxBytes } = UNIT_LIMITS) {
  const folders = new Map();
  for (const file of [...files].sort((a, b) => byteOrder(a.path, b.path))) {
    const folder = path.posix.dirname(file.path);
    if (!folders.has(folder)) folders.set(folder, []);
    folders.get(folder).push(file);
  }
  const units = [];
  let open = null;
  const close = () => {
    if (open?.files.length) units.push(open);
    open = null;
  };
  const size = (list) => list.reduce((sum, file) => sum + file.bytes, 0);
  const fits = (list) => open && open.files.length + list.length <= maxFiles && size(open.files) + size(list) <= maxBytes;
  for (const folder of [...folders.keys()].sort(byteOrder)) {
    const list = folders.get(folder);
    if (fits(list)) {
      open.files.push(...list);
      continue;
    }
    close();
    for (const file of list) {
      if (file.bytes > maxBytes) {
        units.push({ files: [file] });
        continue;
      }
      if (!fits([file])) {
        close();
        open = { files: [] };
      }
      open.files.push(file);
    }
  }
  close();
  const width = Math.max(3, String(units.length).length);
  return units.map((unit, index) => ({ id: `u${String(index + 1).padStart(width, '0')}`, ...unit }));
}
