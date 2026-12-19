#!/usr/bin/env node
// Development only: compares review-changes with the original skill and with a short prompt
// on cases of Cloudflare's benchmark. It downloads the commits of the cases from GitHub and
// starts model sessions, so ask the owner first, with an estimate (CLAUDE.md, rules 7 and 8).
//
// Usage: node scripts/bench/run.mjs --max-usd <n> [--cases a,b] [--arms a,b] [--parallel n]
//        node scripts/bench/run.mjs --report <file.md>
//
// A finished cell is not run again. When the account reaches its limit, or the API cannot be
// reached, the run stops, and the
// cells that it cut go to `discarded`: they count as spent, not as a result. Work files: BENCH_WORK, or sep-bench in the temporary folder.

import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statfsSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { appendEntries } from '../../lib/ledger/ledger.mjs';
import { PLUGIN_ROOT, isMain, sepHome } from '../../lib/paths.mjs';
import { ARMS, grade, reviewCase, session } from './arms.mjs';
import { VULNERABLE, fetchCase, loadCases, makeWorkspace } from './cases.mjs';
import { renderReport } from './report.mjs';

const CASES = path.join(PLUGIN_ROOT, 'upstream', 'security-audit-skill', 'bench', 'cases');
// One group for each language of the development cases, chosen before any result was seen:
// the real commit that brought the defect in, when the group has one in a small repository.
const GROUPS = {
  'otel-go-2fg8': 'intro', 'undici-wgc3': 'intro', 'phpmyfaq-hvx5': 'intro', 'lightrag-q5xx': 'intro',
  'ruby-sdk-r2hc': 'intro', 'lettre-qx53': 'intro', 'mpxj-cjqr': 'added', 'jupyterlab-99xv': 'intro',
};
export const SAMPLE = Object.entries(GROUPS).flatMap(([group, kind]) => [kind, 'fix', 'benign'].map((name) => `${group}-${name}`));
const REVIEWER = 'claude-sonnet-5-5';
const JUDGE = 'claude-opus-5-5';
const RESERVE_USD = 1; // kept for each cell that is running
const MIN_FREE = 3e9;

// Runs jobs in order, some at once. A job starts only while the budget has room for it.
export async function runAll(jobs, { parallel, maxUsd, spent = 0, work, stop = () => null }) {
  const state = { spent, running: 0, stopped: null };
  const queue = [...jobs];
  const worker = async () => {
    while (queue.length > 0 && !state.stopped) {
      if (state.spent + (state.running + 1) * RESERVE_USD > maxUsd) state.stopped = 'the budget is used';
      state.stopped ??= stop();
      if (state.stopped) return;
      const job = queue.shift();
      state.running += 1;
      try {
        const { usd, limited } = await work(job);
        state.spent += usd;
        if (limited) state.stopped = 'the account reached its limit or the API cannot be reached; run the same command later';
      } finally {
        state.running -= 1;
      }
    }
  };
  await Promise.all(Array.from({ length: parallel }, worker));
  return { spent: state.spent, stopped: state.stopped, left: queue.length };
}

const entries = (record, command, project) => record.usage.map((row) => ({
  run_id: null, project, command, agent: command, model: row.model, input: row.inputTokens ?? 0, output: row.outputTokens ?? 0,
  cache_write: row.cacheCreationInputTokens ?? 0, cache_read: row.cacheReadInputTokens ?? 0, usd_equiv: Number((row.costUSD ?? 0).toFixed(6)),
}));
const readJson = (file) => (existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null);
const remove = (dir) => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });

// Keeps a cell that the limit cut, with what it cost, out of the results.
function discard(root, arm, id) {
  const parent = path.join(root, 'discarded');
  mkdirSync(parent, { recursive: true });
  renameSync(path.join(root, 'runs', arm, id), path.join(parent, `${arm}-${id}-${Date.now()}`));
}

// Reviews one case in one arm and grades it. Returns { usd, limited }.
async function runCell({ item, arm }, { root, home }) {
  const dir = path.join(root, 'runs', arm, item.id);
  const file = path.join(dir, 'result.json');
  const project = `bench/${item.id}`;
  let record = readJson(file);
  let usd = 0;
  if (!record) {
    remove(dir);
    mkdirSync(dir, { recursive: true });
    const workspace = path.join(root, 'workspaces', arm, item.id);
    remove(workspace);
    makeWorkspace(item, path.join(root, 'repos', item.repo.replace('/', '__')), workspace);
    const made = await reviewCase(arm, { workspace, dir, model: REVIEWER, run: session, cache: path.join(home, 'cache') });
    record = { case: item.id, kind: item.kind, ...made };
    writeFileSync(file, JSON.stringify(record, null, 1));
    appendEntries(home, entries(record, `bench-${arm}`, project));
    usd += record.usd;
    remove(workspace);
    if (record.limited) {
      console.log(`${item.id} ${arm}: cut by the account limit or an API error, $${usd.toFixed(2)}`);
      discard(root, arm, item.id);
      return { usd, limited: true };
    }
  }
  if (VULNERABLE.includes(item.kind) && record.findings.length > 0 && record.judge?.status !== 'ok') {
    record.judge = await grade(item, record.findings, { dir, model: JUDGE });
    writeFileSync(file, JSON.stringify(record, null, 1));
    appendEntries(home, entries(record.judge, 'bench-judge', project));
    usd += record.judge.usd;
  }
  const blocking = record.findings.filter((finding) => finding.blocking).length;
  console.log([
    `${item.id} ${arm}: ${record.status}`, `${record.findings.length} finding(s)`, `${blocking} blocking`,
    ...(record.judge ? [record.judge.verdicts.map(({ verdict }) => verdict).join('/')] : []), `${record.seconds} s`, `$${record.usd.toFixed(2)}`,
    ...(record.error ? [String(record.error).slice(0, 200)] : []),
  ].join(', '));
  return { usd, limited: record.judge?.limited ?? false };
}

function spentBefore(root) {
  const list = (dir) => (existsSync(dir) ? readdirSync(dir).map((name) => path.join(dir, name)) : []);
  const cells = [...ARMS.flatMap((arm) => list(path.join(root, 'runs', arm))), ...list(path.join(root, 'discarded'))];
  return cells.map((dir) => readJson(path.join(dir, 'result.json'))).filter(Boolean).reduce((sum, { usd, judge }) => sum + usd + (judge?.usd ?? 0), 0);
}

const readResults = (root, cases) => cases.flatMap((item) => ARMS.map((arm) => readJson(path.join(root, 'runs', arm, item.id, 'result.json')))).filter(Boolean);

async function main() {
  const { values } = parseArgs({
    options: { 'max-usd': { type: 'string' }, cases: { type: 'string' }, arms: { type: 'string' }, parallel: { type: 'string', default: '4' }, report: { type: 'string' } },
  });
  const root = path.resolve(process.env.BENCH_WORK ?? path.join(tmpdir(), 'sep-bench'));
  const cases = loadCases(CASES, values.cases?.split(',') ?? SAMPLE);
  if (values.report) {
    writeFileSync(values.report, renderReport(readResults(root, cases), cases, { reviewer: REVIEWER, judge: JUDGE }));
    return;
  }
  const maxUsd = Number(values['max-usd']);
  if (!(maxUsd > 0)) throw new Error('--max-usd is needed: the amount that the owner approved');
  for (const item of cases) fetchCase(item, path.join(root, 'repos'));
  const result = await runAll(cases.flatMap((item) => (values.arms?.split(',') ?? ARMS).map((arm) => ({ item, arm }))), {
    parallel: Number(values.parallel), maxUsd, spent: spentBefore(root),
    work: (job) => runCell(job, { root, home: sepHome() }),
    stop: () => {
      const { bavail, bsize } = statfsSync(root);
      return bavail * bsize < MIN_FREE ? 'the disk is almost full' : null;
    },
  });
  console.log(`Spent $${result.spent.toFixed(2)} of $${maxUsd}.${result.stopped ? ` Stopped: ${result.stopped}; ${result.left} cell(s) not started.` : ''}`);
}

if (isMain(import.meta.url)) {
  main().catch((error) => {
    console.error(error.stack);
    process.exitCode = 1;
  });
}
