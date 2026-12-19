// The project dossier (DESIGN §5): a versioned half in the repository
// (.security/) and a private half in the data folder.
//
// The repository may be hostile, so its half is read without following links and
// never written through one.

import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { ensureHome, writeJson } from '../files.mjs';
import { sepHome } from '../paths.mjs';
import { projectId, projectRoot } from '../project-id.mjs';
import targetFiles from '../safe/target-files.cjs';

export const REPO_DIR = '.security';
const MAX_BYTES = 5 * 1024 * 1024;

// Ids hold "/" and may hold ":", so the folder gets a flat name; the hash keeps
// two ids that flatten to the same text apart.
export function projectFolder(id) {
  const hash = createHash('sha256').update(id).digest('hex').slice(0, 8);
  return `${id.replace(/[^a-z0-9._-]+/gi, '_').slice(0, 80)}-${hash}`;
}

export function locate(dir, home = sepHome()) {
  const root = projectRoot(dir);
  const id = projectId(dir);
  return { id, root, home, privateDir: path.join(home, 'projects', projectFolder(id)) };
}

function readPrivate(file) {
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;
}

// Reads a file of .security/, or null when it does not exist.
export function readRepoText(root, name) {
  const read = targetFiles.readTarget(root, `${REPO_DIR}/${name}`, { maxBytes: MAX_BYTES });
  if (read.skip === 'not found') return null;
  if (read.skip !== undefined) throw new Error(`${REPO_DIR}/${name}: ${read.skip}`);
  return read.text;
}

function readRepoJson(root, name) {
  const text = readRepoText(root, name);
  if (text === null) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${REPO_DIR}/${name} is not valid JSON`);
  }
}

const readMeta = (dossier) => readPrivate(path.join(dossier.privateDir, 'project.json'));

// config.json and accepted.json live in the repository, or in the private half
// when the project was set up to leave the repository untouched. In that case the
// repository has no say: files it brings along are ignored.
export function readShared(dossier, name) {
  return readMeta(dossier)?.repo_files === false
    ? readPrivate(path.join(dossier.privateDir, name))
    : readRepoJson(dossier.root, name);
}

// The same files as they were at a commit. A change under review must not choose the
// rules of its own review. readRepo: (name) => text or null.
export function readSharedAt(dossier, name, readRepo) {
  if (readMeta(dossier)?.repo_files === false) return readPrivate(path.join(dossier.privateDir, name));
  const text = readRepo(`${REPO_DIR}/${name}`);
  if (text === null) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${REPO_DIR}/${name} of the base is not valid JSON`);
  }
}

export function writeShared(dossier, name, value) {
  const meta = readMeta(dossier);
  if (!meta) throw new Error('this project has no dossier yet; run setup first');
  if (!meta.repo_files) {
    writeJson(path.join(dossier.privateDir, name), value);
    return;
  }
  const dir = path.join(dossier.root, REPO_DIR);
  for (const target of [dir, path.join(dir, name)]) {
    const stat = lstatSync(target, { throwIfNoEntry: false });
    if (stat?.isSymbolicLink()) throw new Error(`${target} is a symbolic link; refusing to write through it`);
  }
  writeJson(path.join(dir, name), value);
}

export const isSetUp = (dossier) => readMeta(dossier) !== null;

export function threatModelPath(dossier, config = readShared(dossier, 'config.json')) {
  const inRepo = config?.threat_model_location === 'repo';
  return path.join(inRepo ? path.join(dossier.root, REPO_DIR) : dossier.privateDir, 'THREAT-MODEL.md');
}

const inside = (parent, child) => {
  const relative = path.relative(parent, child);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
};

// Creates both halves. Existing files are kept, so it is safe to run again.
export function createDossier(dossier, { visibility, threatModel, repoFiles = true, now = new Date() }) {
  if (!['public', 'private'].includes(visibility)) throw new Error('--visibility must be public or private');
  const location = threatModel ?? (visibility === 'public' || !repoFiles ? 'private' : 'repo');
  if (!['repo', 'private'].includes(location)) throw new Error('--threat-model must be repo or private');
  if (location === 'repo' && !repoFiles) throw new Error('--threat-model repo cannot be combined with --no-repo-files');
  mkdirSync(dossier.home, { recursive: true, mode: 0o700 });
  if (inside(dossier.root, realpathSync.native(dossier.home))) {
    throw new Error(`the data folder ${dossier.home} is inside the project; set SEP_HOME to a folder outside it`);
  }
  ensureHome(dossier.home);
  for (const dir of ['knowledge', 'runs']) mkdirSync(path.join(dossier.privateDir, dir), { recursive: true });

  const metaFile = path.join(dossier.privateDir, 'project.json');
  if (!existsSync(metaFile)) writeJson(metaFile, { version: 1, id: dossier.id, repo_files: repoFiles, created: now.toISOString() });
  if (!existsSync(path.join(dossier.privateDir, 'findings.json'))) {
    writeJson(path.join(dossier.privateDir, 'findings.json'), { version: 1, findings: [] });
  }
  if (readShared(dossier, 'config.json') === null) {
    writeShared(dossier, 'config.json', { version: 1, visibility, threat_model_location: location });
  }
  if (readShared(dossier, 'accepted.json') === null) writeShared(dossier, 'accepted.json', { version: 1, accepted: [] });
  return { config: readShared(dossier, 'config.json'), threat_model: threatModelPath(dossier) };
}
