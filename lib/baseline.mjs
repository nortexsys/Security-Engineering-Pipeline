#!/usr/bin/env node
// The baseline: which content of which files was reviewed, and what was found.
//
// Usage: node lib/baseline.mjs status [--cwd <dir>]
//
// Format and rules adapted from https://github.com/cloudflare/security-audit-skill,
//   skills/security-audit/unit-review/{plan-units,merge-units}.cjs
//   at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).

import { createHash } from 'node:crypto';
import { closeSync, existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { locate, threatModelPath } from './dossier/dossier.mjs';
import { writeJson } from './files.mjs';
import { isMain } from './paths.mjs';
import targetFiles from './safe/target-files.cjs';

const MAX_BYTES = 64 * 1024 * 1024;
const VERSION = 1;

// The git blob id of a file's content, or null when the file cannot be read
// safely (missing, a link, not a regular file, too large).
export function contentHash(root, file) {
  const opened = targetFiles.openTarget(root, file);
  if (opened.skip !== undefined) return null;
  try {
    const { buffer } = targetFiles.readOpen(opened.fd, opened.size, MAX_BYTES);
    return buffer ? createHash('sha1').update(`blob ${buffer.length}\0`).update(buffer).digest('hex') : null;
  } finally {
    closeSync(opened.fd);
  }
}

export function threatModelHash(dossier) {
  const file = threatModelPath(dossier);
  return existsSync(file) ? createHash('sha256').update(readFileSync(file)).digest('hex') : null;
}

// units: [{ id, files: [path] }]. Pass only units whose review succeeded, so that
// the next audit reads the others again.
export function buildBaseline({ root, units, commit = null, threatModel = null, findings = [] }) {
  const files = {};
  for (const unit of units) {
    for (const file of unit.files) {
      const blob = contentHash(root, file);
      if (blob !== null) files[file] = { blob, unit: unit.id };
    }
  }
  return { version: VERSION, commit, threat_model: threatModel, files, findings: [...findings].sort() };
}

// Ids of the units that need a new review. A unit is current when the baseline
// holds every file of it with the same content. A changed threat model makes
// every unit stale.
export function staleUnits(baseline, root, units, { threatModel = null } = {}) {
  const changed = (file) => {
    const blob = contentHash(root, file);
    const known = Object.hasOwn(baseline.files, file) ? baseline.files[file].blob : null;
    return blob === null || blob !== known;
  };
  return units
    .filter((unit) => baseline.threat_model !== threatModel || unit.files.some(changed))
    .map((unit) => unit.id);
}

// The units as the baseline recorded them.
export function baselineUnits(baseline) {
  const units = new Map();
  for (const [file, { unit }] of Object.entries(baseline.files)) {
    if (!units.has(unit)) units.set(unit, { id: unit, files: [] });
    units.get(unit).files.push(file);
  }
  return [...units.values()];
}

const baselineFile = (dossier) => path.join(dossier.privateDir, 'baseline.json');

export const saveBaseline = (dossier, baseline) => writeJson(baselineFile(dossier), baseline);

export function loadBaseline(dossier) {
  if (!existsSync(baselineFile(dossier))) return null;
  const baseline = JSON.parse(readFileSync(baselineFile(dossier), 'utf8'));
  if (baseline?.version !== VERSION || typeof baseline.files !== 'object' || baseline.files === null) {
    throw new Error(`${baselineFile(dossier)} is not a baseline of version ${VERSION}`);
  }
  return baseline;
}

if (isMain(import.meta.url)) {
  try {
    const { values, positionals } = parseArgs({ allowPositionals: true, options: { cwd: { type: 'string' } } });
    if (positionals[0] !== 'status') throw new Error('usage: baseline.mjs status [--cwd <dir>]');
    const dossier = locate(values.cwd ?? process.cwd());
    const baseline = loadBaseline(dossier);
    if (!baseline) {
      console.log('No baseline yet: no audit of this project has finished.');
    } else {
      const units = baselineUnits(baseline);
      const threatModel = threatModelHash(dossier);
      const stale = staleUnits(baseline, dossier.root, units, { threatModel });
      const model = threatModel === baseline.threat_model ? '' : ' The threat model changed, so every unit is stale.';
      console.log(`${stale.length} of ${units.length} unit(s) stale.${model}`);
      for (const id of stale) console.log(`- ${id}`);
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
