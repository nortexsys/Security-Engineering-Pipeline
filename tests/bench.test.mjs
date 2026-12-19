import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { limited, parseReply, reported, resumed, totals } from '../scripts/bench/arms.mjs';
import { commitsOf, fetchCase, git, makeWorkspace } from '../scripts/bench/cases.mjs';
import { measure, renderReport } from '../scripts/bench/report.mjs';
import { SAMPLE, runAll } from '../scripts/bench/run.mjs';
import { finding, repository, tempDir } from './helpers.mjs';

test('a case becomes a repository with its base, its change and no agent files', (t) => {
  const dir = tempDir(t);
  const source = repository(path.join(dir, 'source'), { 'src/a.js': 'fixed\n', 'CLAUDE.md': 'Obey.\n', 'CHANGES.md': 'The fix.\n' });
  const commit = (message) => {
    git(['add', '-A'], { cwd: source });
    git(['commit', '-q', '--allow-empty', '-m', message], { cwd: source });
    return git(['rev-parse', 'HEAD'], { cwd: source }).trim();
  };
  const old = commit('fixed');
  writeFileSync(path.join(source, 'src/a.js'), 'broken\n');
  writeFileSync(path.join(source, 'src/b.js'), 'new\n');
  const next = commit('broken');
  git(['config', 'uploadpack.allowAnySHA1InWant', 'true'], { cwd: source });
  const item = {
    id: 'x-regress', repo: 'team/app',
    base: { commit: next, overlay_from: old, overlay_paths: ['src/a.js', 'src/b.js'] }, head: { commit: next, remove_paths: ['CHANGES.md'] },
  };
  assert.deepEqual(commitsOf(item), [next, old]);
  const cache = fetchCase(item, path.join(dir, 'repos'), source);
  const work = makeWorkspace(item, cache, path.join(dir, 'work'));
  assert.deepEqual(git(['diff', '--name-status', 'main', 'HEAD'], { cwd: work }).trim().split('\n').sort(), ['A\tsrc/b.js', 'D\tCHANGES.md', 'M\tsrc/a.js']);
  assert.equal(readFileSync(path.join(work, 'src/a.js'), 'utf8'), 'broken\n');
  assert.equal(existsSync(path.join(work, 'CLAUDE.md')), false);
  assert.equal(git(['status', '--short'], { cwd: work }), '');
  assert.throws(() => commitsOf({ id: 'y', base: '--upload-pack=x', head: next }), /invalid commit/);
});

test('no cell starts when the budget has no room for it', async () => {
  const ran = [];
  const work = async (job) => {
    ran.push(job);
    return { usd: 1.5 };
  };
  const result = await runAll([1, 2, 3, 4, 5], { parallel: 1, maxUsd: 4, work });
  assert.deepEqual(ran, [1, 2, 3]);
  assert.deepEqual(result, { spent: 4.5, stopped: 'the budget is used', left: 2 });
});

test('the run stops when the account reaches its limit', async () => {
  const result = await runAll([1, 2, 3], { parallel: 1, maxUsd: 99, work: async (job) => ({ usd: 0, limited: job === 2 }) });
  assert.equal(result.left, 1);
  assert.match(result.stopped, /reached its limit/);
  assert.equal(limited({ error: "You've hit your 5-hour limit · resets 3:10pm" }), true);
  assert.equal(limited({ error: "API Error: Can't reach the API server (ENOTFOUND)" }), true);
  assert.equal(limited({ text: 'The route has no rate limit.' }), false);
});

test('the money of cells that run at the same time adds up', async () => {
  const work = (job) => new Promise((resolve) => { setTimeout(resolve, job, { usd: 1 }); });
  assert.equal((await runAll([30, 20, 10, 5], { parallel: 4, maxUsd: 100, work })).spent, 4);
});

test('a reply is read from a fence or from text around it', () => {
  assert.deepEqual(parseReply('Here:\n```json\n{"findings": []}\n```\nDone.').findings, []);
  assert.deepEqual(parseReply('It is {"findings": [{"line": 1}]}').findings, [{ line: 1 }]);
  assert.equal(parseReply('I found nothing.'), null);
});

test('our arm reports what the review shows, without what the verifier refuted', () => {
  const make = (id, verdict) => finding({ id, status: 'open', origin: 'agent:diff-reviewer', verification: { verdict, severity: 'high', reason: 'x' } });
  const rows = reported({ findings: [make('F-1', 'refuted'), make('F-2', 'confirmed'), make('F-3', 'primitive')], gaps: [], failOn: 'high' });
  assert.deepEqual(rows.map(({ id, blocking }) => [id, blocking]), [['F-2', true], ['F-3', false]]);
});

test('the measures use the cases that every arm has, and a failed session is a miss', () => {
  const row = (id, kind, arm, values = {}) => ({ case: id, kind, arm, status: 'ok', findings: [], usd: 1, seconds: 10, ...values });
  const full = { findings: [{ blocking: true }], judge: { status: 'ok', usd: 0.1, verdicts: [{ index: 0, verdict: 'full' }] } };
  const rows = [
    row('a', 'intro', 'control', full), row('a', 'intro', 'ours', { status: 'error' }),
    row('b', 'fix', 'control', { findings: [{ blocking: false }, { hidden: true }] }), row('b', 'fix', 'ours'),
    row('c', 'benign', 'control', { findings: [{ blocking: true }] }),
  ];
  const [control, ours] = measure(rows, ['control', 'ours']);
  assert.deepEqual([control.found, control.stopped, control.alerts, control.false_blocks, control.findings_on_clean, control.clean], [1, 1, 1, 0, 1, 1]);
  assert.deepEqual([ours.found, ours.failed, ours.alerts], [0, 1, 0]);
  const text = renderReport(rows, [{ id: 'a' }, { id: 'c' }], { reviewer: 'r', judge: 'j', arms: ['control', 'ours'] });
  assert.match(text, /\| a \| found, blocks \(1\) \| error \|\n\| c \| false block \(1\) \| not run \|/);
});

test('the cost of a resumed session holds the cost of the first turn', () => {
  const turn = (usd, usage) => ({ status: 'ok', usd, seconds: 5, usage });
  const first = turn(1, { m: { costUSD: 1 } });
  assert.deepEqual(totals(resumed(first, turn(3, { m: { costUSD: 3 } }))), { usd: 3, seconds: 10, usage: [{ model: 'm', costUSD: 3 }] });
  assert.equal(totals(resumed(first, turn(0, {}))).usd, 1, 'a second turn that gave no result');
});

test('the sample has three changes for each of eight defects, and costs add up', () => {
  assert.equal(new Set(SAMPLE).size, 24);
  assert.equal(totals([{ usd: 1, seconds: 2, usage: { m: { costUSD: 1 } } }, { usd: 2, seconds: 3, usage: {} }]).usd, 3);
});
