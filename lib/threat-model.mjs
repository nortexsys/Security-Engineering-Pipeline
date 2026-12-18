#!/usr/bin/env node
// Keeps the threat model of a project (DESIGN §5). Agents only write a draft in the
// private dossier; `save` puts it in force after the owner has read it.
//
// Usage: node lib/threat-model.mjs status [--cwd <dir>]
//        node lib/threat-model.mjs save [--replace] [--cwd <dir>]

import { copyFileSync, existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { knowledge, readThreatModel } from './audit.mjs';
import { isSetUp, locate, threatModelPath } from './dossier/dossier.mjs';
import { writeAtomic } from './files.mjs';
import { isMain, sepHome } from './paths.mjs';
import { compileGlob, parseThreatModel } from './unit-review/threat-model-format.mjs';
import { listFiles } from './unit-review/review-files.mjs';

const MAX_LINES = 250;

function open(cwd, home) {
  const dossier = locate(cwd, home);
  if (!isSetUp(dossier)) throw new Error('this project has no dossier yet; run setup first');
  return { dossier, draft: knowledge(dossier, 'threat-model-draft.md') };
}

// What is wrong with a text: each entry makes the threat model less useful, none is fatal.
export function problems(text, files) {
  const found = [];
  const lines = text.trimEnd().split('\n').length;
  if (lines > MAX_LINES) found.push(`It has ${lines} lines; keep it under ${MAX_LINES}, because every agent reads it.`);
  const surfaces = parseThreatModel(text);
  if (surfaces.length === 0) found.push('It has no surface (a heading "### S1 <name>" under "## Surfaces").');
  for (const { id, globs } of surfaces) {
    if (globs.length === 0) found.push(`Surface ${id} has no "- paths:" line.`);
    for (const glob of globs) {
      const matcher = compileGlob(glob);
      if (!files.some((file) => matcher.test(file))) found.push(`Surface ${id}: no file matches ${glob}.`);
    }
  }
  return found;
}

export function status({ cwd = process.cwd(), home = sepHome() } = {}) {
  const { dossier, draft } = open(cwd, home);
  const read = (text) => ({
    lines: text.trimEnd().split('\n').length,
    assumed: text.split('\n').filter((line) => line.includes('(assumed)')).map((line) => line.trim()),
    problems: problems(text, listFiles(dossier.root)),
  });
  const current = readThreatModel(dossier);
  return {
    file: threatModelPath(dossier),
    in_repository: threatModelPath(dossier).startsWith(dossier.root + path.sep),
    current: current === null ? null : read(current),
    draft_file: draft,
    draft: existsSync(draft) ? read(readFileSync(draft, 'utf8')) : null,
  };
}

export function save({ cwd = process.cwd(), home = sepHome(), replace = false } = {}) {
  const { dossier, draft } = open(cwd, home);
  if (!existsSync(draft)) throw new Error('there is no draft to save');
  const file = threatModelPath(dossier);
  let previous = null;
  if (existsSync(file)) {
    if (!replace) throw new Error(`${file} exists already; use --replace to put the draft in its place`);
    previous = knowledge(dossier, 'threat-model-previous.md');
    copyFileSync(file, previous);
  }
  writeAtomic(file, readFileSync(draft, 'utf8'));
  return { file, previous };
}

if (isMain(import.meta.url)) {
  try {
    const { values, positionals: [action] } = parseArgs({ allowPositionals: true, options: { cwd: { type: 'string' }, replace: { type: 'boolean' } } });
    if (action !== 'status' && action !== 'save') throw new Error('usage: threat-model.mjs status | save [--replace]');
    console.log(JSON.stringify(action === 'save' ? save(values) : status(values), null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
