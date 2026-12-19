#!/usr/bin/env node
// Reviews one change (DESIGN §9): the working tree against the point where its branch left
// the base, with committed and uncommitted work.
//
// Usage: node lib/review-changes.mjs estimate [--base <ref> | --uncommitted]
//        node lib/review-changes.mjs start --session <id> [--base <ref> | --uncommitted]
// Both accept --cwd <dir>. start prints the same JSON as lib/audit.mjs, and its `next` and
// `stop` continue and end the review.
//
// The change cannot choose the rules of its own review: the threat model, config.json and
// accepted.json are read from the base. The idea comes from build-packet.cjs of
// https://github.com/cloudflare/security-audit-skill at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { forecast, render } from './advise.mjs';
import { advance, stateFile } from './audit.mjs';
import { loadBaseline } from './baseline.mjs';
import { scan } from './deterministic/scan.mjs';
import { gitOf, inChange, readBytes, readChange } from './diff-review/change.mjs';
import { changePacket } from './diff-review/diff-packet.mjs';
import { coverageGaps } from './diff-review/gate.mjs';
import { REPO_DIR, isSetUp, locate, readSharedAt, threatModelPath } from './dossier/dossier.mjs';
import { writeJson } from './files.mjs';
import { findingId, loadFindings } from './findings.mjs';
import { openRunOf } from './ledger/session.mjs';
import { isMain, sepHome } from './paths.mjs';
import { openRun } from './run-context.mjs';
import safeGit from './safe/safe-git.cjs';
import { loadSettings } from './settings.mjs';
import { inScope } from './unit-review/review-files.mjs';

const FILE_BYTES = 16 * 1024 * 1024;
// A change could bring these along to hide files from a scanner.
const SILENCERS = /^(\.gitignore|\.semgrepignore|\.gitleaksignore|\.trivyignore(\.ya?ml)?)$/;
const NOT_SCANNED = ['dossier', 'binary', 'vendored', 'generated'];

const readIf = (file) => (existsSync(file) ? readFileSync(file, 'utf8') : null);
const blobOf = (buffer) => createHash('sha1').update(`blob ${buffer.length}\0`).update(buffer).digest('hex');

// The rules of the review, from the base of the change.
function rulesAt(dossier, from) {
  const git = gitOf(dossier.root);
  const at = (name) => git(['show', `${from}:${name}`], { allowFail: true });
  const config = readSharedAt(dossier, 'config.json', at);
  const file = threatModelPath(dossier, config);
  const inRepo = config?.threat_model_location === 'repo';
  return { config: config ?? {}, accepted: readSharedAt(dossier, 'accepted.json', at) ?? { accepted: [] }, threatModel: inRepo ? at(`${REPO_DIR}/${path.basename(file)}`) : readIf(file) };
}

// The content of a file at a commit has the given blob id, with either kind of line end:
// git can change them in the working tree.
function sameContent(root, commit, name, blob) {
  try {
    const buffer = safeGit.gitTarget(root, ['show', `${commit}:${name}`], { maxBuffer: 256 * 1024 * 1024 });
    return blobOf(buffer) === blob || blobOf(Buffer.from(buffer.toString('latin1').replace(/\r?\n/g, '\r\n'), 'latin1')) === blob;
  } catch (error) {
    safeGit.rethrowRefused(error);
    return false;
  }
}

// What the last audit found in these files before the change. An audit of the branch
// itself, or of work that nobody had committed, does not count: it would hide the
// defects of the change.
export function knownBefore(dossier, change) {
  const baseline = loadBaseline(dossier);
  const reports = 'defects from before the change can appear as new';
  if (!baseline) return { known: [], notes: [`There is no baseline of an audit, so ${reports}.`] };
  const { from } = change.base;
  const older = baseline.commit && gitOf(dossier.root)(['merge-base', '--is-ancestor', baseline.commit, from], { allowFail: true }) !== null;
  if (!older) return { known: [], notes: [`The last audit was not made on the base of this change, so it is not used and ${reports}.`] };
  const names = new Map();
  let other = 0;
  for (const file of change.files.filter(({ status, review }) => review && status !== 'added')) {
    const entry = Object.hasOwn(baseline.files, file.oldPath) ? baseline.files[file.oldPath] : null;
    if (entry && sameContent(dossier.root, baseline.commit, file.oldPath, entry.blob)) names.set(file.oldPath, file.path);
    else other += 1;
  }
  const ids = new Set(baseline.findings);
  return {
    known: loadFindings(dossier).filter(({ id, file, status, verification }) => ids.has(id) && names.has(file) && status !== 'fixed' && verification?.verdict !== 'refuted')
      .map((finding) => ({ ...finding, file: names.get(finding.file) })),
    notes: other > 0 ? [`The last audit does not cover ${other} of the changed files: there, ${reports}.`] : [],
  };
}

// Copies the changed files to a folder of their own, so that the scanners read nothing else.
// The folder gets an empty git repository: Semgrep would otherwise look for one above it.
function snapshot(root, files, folder) {
  const names = [];
  mkdirSync(folder, { recursive: true });
  for (const file of files) {
    if (file.status === 'deleted' || file.link || file.unread || NOT_SCANNED.includes(file.reason) || SILENCERS.test(path.posix.basename(file.path))) continue;
    const read = readBytes(root, file.path, FILE_BYTES);
    if (read.skip !== undefined) continue;
    const target = path.join(folder, file.path);
    mkdirSync(path.dirname(target), { recursive: true });
    writeFileSync(target, read.buffer);
    names.push(file.path);
  }
  if (names.length > 0) execFileSync('git', ['init', '--quiet', '--template=', folder], { stdio: 'ignore' });
  return names;
}

async function scanChange({ root, home, out, files }, run) {
  const folder = path.join(out, 'files');
  try {
    const names = snapshot(root, files, folder);
    if (names.length === 0) return { summary: { tools: {}, warnings: [] }, findings: {} };
    return await run({ root: folder, home, out, files: names });
  } finally {
    rmSync(folder, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

// Only what is at a changed line, and that no audit found before.
export function newResults(findings, change, known) {
  const files = new Map(change.files.map((file) => [file.path, file]));
  const before = new Map(known.map((finding) => [findingId(finding), finding.id]));
  const scanned = new Set();
  const left = Object.fromEntries(Object.entries(findings).map(([tool, list]) => [tool, list.filter((finding) => {
    if (!files.has(finding.file) || !inChange(files.get(finding.file), finding.line)) return false;
    const id = before.get(findingId(finding));
    if (id) scanned.add(id);
    return !id;
  }).map((finding) => ({ ...finding, change: 'introduced' }))]));
  return { findings: left, scanned: [...scanned] };
}

function prepare({ cwd = process.cwd(), home = sepHome(), base = null, uncommitted = false }) {
  const dossier = locate(cwd, home);
  if (!isSetUp(dossier)) throw new Error('this project has no dossier yet; run setup first');
  const change = readChange(dossier.root, { base, uncommitted });
  const rules = rulesAt(dossier, change.base.from);
  const settings = loadSettings(dossier, { shared: rules.config });
  for (const file of change.files) if (file.review && !inScope(file.path, settings)) Object.assign(file, { review: false, reason: "outside the scope in the project's config.json" });
  const own = change.files.filter((file) => file.path.startsWith(`${REPO_DIR}/`)).map((file) => file.path);
  if (own.length > 0) change.warnings.push(`This change edits ${own.join(', ')}. The review used the version of the base. A person must read the edit, because it changes the rules of later reviews.`);
  return { dossier, change, rules, settings };
}

export function estimate(options) {
  const { dossier, change, settings } = prepare(options);
  const review = change.files.filter((file) => file.review);
  return {
    ...forecast({
      dossier, settings, home: options.home ?? sepHome(), now: options.now ?? new Date(), scan: review.length > 0 ? [0.2, 1, 5] : [0, 0.2, 1],
      steps: [
        { step: 'review', agents: { 'diff-reviewer': review.length > 0 ? [1, 1, 1] : [0, 0, 0] } },
        { step: 'verify', agents: { verifier: review.length > 0 ? [0, 1, 2] : [0, 0, 1] } },
      ],
    }),
    title: 'the change review',
    subject: `The working tree against ${change.base.ref} (${change.base.from.slice(0, 12)}): ${review.length} of ${change.files.length} changed file(s) to review, +${review.reduce((sum, file) => sum + file.added, 0)} -${review.reduce((sum, file) => sum + file.deleted, 0)} lines.`,
    facts: [...change.warnings, ...settings.notes, ...coverageGaps(change.files)],
  };
}

// tools: replaced in tests.
export async function start({ session, home = sepHome(), now = new Date(), ...options }, tools = {}) {
  const before = openRunOf(home, session);
  if (before?.dir && !before.closing) throw new Error('a review is already open in this session; continue it with next, or end it with stop');
  const { dossier, change, rules, settings } = prepare({ ...options, home });
  const { known, notes } = knownBefore(dossier, change);
  const run = openRun({ session, command: 'review-changes', cwd: dossier.root, home, now, dir: (id) => path.join(dossier.privateDir, 'runs', id) });
  const scanned = await scanChange({ root: dossier.root, home, out: path.join(run.dir, 'scan'), files: change.files }, tools.scan ?? scan);
  const results = newResults(scanned.findings, change, known);
  const made = change.files.some((file) => file.review) ? changePacket({ root: dossier.root, change, threatModel: rules.threatModel, known }) : null;
  writeJson(stateFile(run.dir), {
    version: 1,
    flow: 'review-changes',
    run_id: run.run_id,
    started: now.toISOString(),
    stage: 'review',
    opened: false,
    commit: change.base.head,
    parallel: settings.parallel,
    models: settings.models,
    threat_model: rules.threatModel,
    accepted: rules.accepted,
    units: [],
    change: {
      base: change.base,
      // The lines are in the packet and in `rendered`.
      files: change.files.map(({ hunks, ...file }) => file),
      known: made?.shown ?? [],
      scanned: results.scanned,
      fail_on: settings.failOn,
      packet: made?.text ?? null,
    },
    scan: { summary: scanned.summary, findings: results.findings },
    packets: {},
    findings: [],
    verified: [],
    incomplete: [],
    groups: [],
    owner_facts: [],
    gaps: [
      ...coverageGaps(change.files),
      ...Object.entries(scanned.summary.tools).filter(([, { status }]) => status === 'failed').map(([name, tool]) => `The scanner ${name} failed: ${tool.notes.join(' ')}`),
    ],
    notes: [
      ...change.warnings, ...settings.notes, ...notes,
      ...(rules.threatModel ? [] : ['There is no threat model at the base: the reviewer assumed who the attackers are.']),
    ],
  });
  return { run_id: run.run_id, ...advance(dossier, run.dir, { now: now.getTime() }) };
}

if (isMain(import.meta.url)) {
  try {
    const { values, positionals: [action] } = parseArgs({
      allowPositionals: true, options: { session: { type: 'string' }, cwd: { type: 'string' }, base: { type: 'string' }, uncommitted: { type: 'boolean' } },
    });
    if (action === 'estimate') console.log(render(estimate(values)));
    else if (action === 'start') console.log(JSON.stringify(await start(values), null, 2));
    else throw new Error('usage: review-changes.mjs estimate | start --session <id> [--base <ref> | --uncommitted]');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
