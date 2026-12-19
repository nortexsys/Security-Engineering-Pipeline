#!/usr/bin/env node
// The findings register of a project: stable ids, status and history.
//
// Usage: node lib/findings.mjs list [--status open|fixed|accepted|false_positive|all] [--json]
//        node lib/findings.mjs show <id>
//        node lib/findings.mjs set <id> <status> --reason <text>
//        node lib/findings.mjs record --origin <origin> <findings.json>
// Every command accepts --cwd <dir>.
//
// The rule for stable ids is adapted from https://github.com/cloudflare/security-audit-skill,
//   skills/security-audit/{unit-review/merge-units,diff-review/gate}.cjs
//   at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { isSetUp, locate, readShared, writeShared } from './dossier/dossier.mjs';
import { withLock, writeJson } from './files.mjs';
import { isMain } from './paths.mjs';
import { readFindingsFile, validateFindings } from './validate/findings.mjs';
import jsonSchema from './validate/json-schema.cjs';

export const STATUSES = ['open', 'fixed', 'accepted', 'false_positive'];
const DECIDED = ['accepted', 'false_positive'];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];

export class InvalidFindings extends Error {
  constructor(errors) {
    super(`invalid findings, nothing was recorded:\n${errors.map((message) => `- ${message}`).join('\n')}`);
    this.errors = errors;
  }
}

const registerFile = (dossier) => path.join(dossier.privateDir, 'findings.json');

export function loadFindings(dossier) {
  if (!isSetUp(dossier)) throw new Error('this project has no dossier yet; run setup first');
  return JSON.parse(readFileSync(registerFile(dossier), 'utf8')).findings;
}

function save(dossier, findings) {
  // One by one: the register can outgrow the limits meant for an agent's output.
  for (const finding of findings) {
    const errors = validateFindings([finding], { stored: true });
    if (errors.length > 0) throw new InvalidFindings(errors);
  }
  writeJson(registerFile(dossier), { version: 1, findings });
}

const loadAccepted = (dossier, shared = readShared(dossier, 'accepted.json')) => {
  const list = shared?.accepted ?? [];
  if (!Array.isArray(list)) throw new Error('accepted.json: "accepted" must be a list');
  return list.filter((entry) => typeof entry?.id === 'string' && DECIDED.includes(entry.status));
};

// An id stays the same while the file, category and title stay the same.
export function findingId({ file, category, title }) {
  return `F-${createHash('sha256').update(`${file}\n${category}\n${title.toLowerCase()}`).digest('hex').slice(0, 10)}`;
}

// Gives every finding an id. An agent that words a known defect differently can
// name it in `previous`. That is believed only for the same file, once, and for a
// defect the owner decided to ignore only with the same category too: otherwise a
// new defect could hide behind an accepted one.
export function assignIds(findings, known) {
  const byId = new Map(known.map((finding) => [finding.id, finding]));
  const ids = new Array(findings.length).fill(null);
  const used = new Set();
  findings.forEach((finding, index) => {
    const old = byId.get(finding.previous);
    if (!old || used.has(old.id) || old.file !== finding.file) return;
    if (DECIDED.includes(old.status) && old.category !== finding.category) return;
    ids[index] = old.id;
    used.add(old.id);
  });
  findings.forEach((finding, index) => {
    if (ids[index]) return;
    const stem = findingId(finding);
    let id = stem;
    for (let n = 2; used.has(id); n += 1) id = `${stem}-${n}`;
    ids[index] = id;
    used.add(id);
  });
  return ids;
}

// Adds validated agent or tool findings to the register. Returns the stored
// findings with isNew set on those that were not known. accepted: the content of
// accepted.json, when the one of the working tree is not to be trusted.
export function recordFindings(dossier, findings, { origin, accepted: shared, now = new Date() }) {
  const errors = validateFindings(findings, { repo: dossier.root });
  if (errors.length > 0) throw new InvalidFindings(errors);
  const ts = now.toISOString();
  return withLock(registerFile(dossier), () => {
    const register = new Map(loadFindings(dossier).map((finding) => [finding.id, finding]));
    const accepted = new Map(loadAccepted(dossier, shared).map((entry) => [entry.id, entry]));
    const ids = assignIds(findings, [...register.values()]);
    const result = findings.map(({ previous, ...finding }, index) => {
      const id = ids[index];
      const old = register.get(id);
      let { status, history } = old ?? {};
      if (!old) {
        status = 'open';
        history = [{ ts, status, reason: 'Reported' }];
      } else if (status === 'fixed') {
        status = 'open';
        history = [...history, { ts, status, reason: 'Reported again after it was marked as fixed' }];
      }
      // accepted.json travels with the repository, so it may hold a decision made elsewhere.
      const decision = accepted.get(id);
      if (status === 'open' && decision) {
        status = decision.status;
        history = [...history, { ts, status, reason: `Decided in accepted.json: ${decision.reason ?? 'no reason given'}` }];
      }
      const stored = {
        ...finding,
        id,
        origin: old?.origin ?? origin,
        status,
        first_seen: old?.first_seen ?? ts,
        last_seen: ts,
        ...(old?.verification ? { verification: old.verification } : {}),
        history,
      };
      register.set(id, stored);
      return { ...stored, isNew: !old };
    });
    save(dossier, [...register.values()]);
    return result;
  });
}

// Stores the verifier's results: { [id]: verification }. Returns the changed findings.
export function setVerifications(dossier, verifications) {
  return withLock(registerFile(dossier), () => {
    const findings = loadFindings(dossier);
    const changed = findings.filter(({ id }) => Object.hasOwn(verifications, id));
    const missing = Object.keys(verifications).filter((id) => !changed.some((finding) => finding.id === id));
    if (missing.length > 0) throw new Error(`no finding ${missing.join(', ')} in this project`);
    for (const finding of changed) finding.verification = verifications[finding.id];
    save(dossier, findings);
    return changed;
  });
}

// Records a decision of the project owner.
export function setStatus(dossier, id, status, { reason, now = new Date() }) {
  if (!STATUSES.includes(status)) throw new Error(`status must be one of ${STATUSES.join(', ')}`);
  if (!reason?.trim()) throw new Error('--reason is required');
  return withLock(registerFile(dossier), () => {
    const findings = loadFindings(dossier);
    const finding = findings.find((item) => item.id === id);
    if (!finding) throw new Error(`no finding ${id} in this project`);
    finding.status = status;
    finding.history.push({ ts: now.toISOString(), status, reason: reason.trim() });
    const errors = validateFindings([finding], { stored: true });
    if (errors.length > 0) throw new InvalidFindings(errors);
    const others = loadAccepted(dossier).filter((entry) => entry.id !== id);
    const own = DECIDED.includes(status) ? [{ id, status, reason: reason.trim(), date: now.toISOString().slice(0, 10) }] : [];
    writeShared(dossier, 'accepted.json', { version: 1, accepted: [...others, ...own] });
    save(dossier, findings);
    return finding;
  });
}

// Findings hold text taken from reviewed code: no control characters, no table breaks.
const safe = (text) => jsonSchema.escapeUnsafeDiagnosticCharacters(String(text)).replaceAll('|', '\\|');

export function renderList(findings) {
  if (findings.length === 0) return 'No findings.';
  const rank = (finding) => SEVERITIES.indexOf(finding.verification?.severity ?? finding.severity);
  const rows = [...findings]
    .sort((a, b) => rank(a) - rank(b) || a.id.localeCompare(b.id))
    .map((finding) => [
      finding.id, finding.verification?.severity ?? finding.severity, finding.status, finding.verification?.verdict ?? 'not verified',
      finding.title, `${finding.file}:${finding.line}`, finding.first_seen.slice(0, 10),
    ].map(safe).join(' | '));
  return ['| Id | Severity | Status | Verdict | Title | Place | First seen |', '|---|---|---|---|---|---|---|', ...rows.map((row) => `| ${row} |`)].join('\n');
}

function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      cwd: { type: 'string' }, status: { type: 'string', default: 'open' }, json: { type: 'boolean' },
      reason: { type: 'string' }, origin: { type: 'string' },
    },
  });
  const [command, ...args] = positionals;
  const dossier = locate(values.cwd ?? process.cwd());
  if (command === 'list') {
    if (values.status !== 'all' && !STATUSES.includes(values.status)) throw new Error(`--status must be all or one of ${STATUSES.join(', ')}`);
    const findings = loadFindings(dossier).filter(({ status }) => values.status === 'all' || status === values.status);
    console.log(values.json ? JSON.stringify(findings, null, 2) : renderList(findings));
  } else if (command === 'show' && args.length === 1) {
    const finding = loadFindings(dossier).find(({ id }) => id === args[0]);
    if (!finding) throw new Error(`no finding ${args[0]} in this project`);
    console.log(JSON.stringify(finding, null, 2));
  } else if (command === 'set' && args.length === 2) {
    const finding = setStatus(dossier, args[0], args[1], { reason: values.reason });
    console.log(`${finding.id} is now ${finding.status}: ${safe(finding.title)}`);
  } else if (command === 'record' && args.length === 1) {
    const recorded = recordFindings(dossier, readFindingsFile(args[0]), { origin: values.origin });
    console.log(`${recorded.length} recorded, ${recorded.filter(({ isNew }) => isNew).length} new.\n\n${renderList(recorded)}`);
  } else {
    throw new Error('usage: findings.mjs list | show <id> | set <id> <status> --reason <text> | record --origin <origin> <file>');
  }
}

if (isMain(import.meta.url)) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
