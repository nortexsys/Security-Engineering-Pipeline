import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { countAgents, defaultModel, estimate, measuredUsage, render } from '../lib/advise.mjs';
import { buildBaseline, saveBaseline } from '../lib/baseline.mjs';
import { createDossier, locate } from '../lib/dossier/dossier.mjs';
import { appendEntries } from '../lib/ledger/ledger.mjs';
import { ROLES } from '../lib/settings.mjs';
import { repository, tempDir } from './helpers.mjs';

function project(t, files = { 'src/app.js': 'one\ntwo\n', 'lib/db.js': 'x\n' }) {
  const dir = tempDir(t);
  const home = path.join(dir, 'home');
  const root = repository(path.join(dir, 'app'), files);
  const dossier = locate(root, home);
  createDossier(dossier, { visibility: 'private' });
  return { cwd: root, home, dossier };
}

const entry = (agent, run, values = {}) => ({
  run_id: run, project: 'p', command: 'audit', agent, model: 'claude-sonnet-5-5', input: 1, output: 2, cache_write: 3, cache_read: 4, usd_equiv: 0.5, ...values,
});

test('the steps of a small project are counted as the audit runs them', () => {
  const steps = countAgents({ units: 1, map: false, history: 0, scanner: [0, 0, 5], invariants: 0 });
  const agents = Object.fromEntries(steps.map(({ step, agents: roles }) => [step, roles]));
  assert.deepEqual(agents.map, { cartographer: [1, 1, 1], historian: [0, 0, 0] });
  assert.deepEqual(agents.review, { 'unit-reviewer': [1, 1, 1] });
  assert.deepEqual(agents.verify, { verifier: [1, 1, 1] });
  assert.deepEqual(agents.cross, { 'chain-analyst': [0, 1, 1] });
  assert.deepEqual(agents.report, { reporter: [1, 1, 1] });
});

test('more units, fixes and questions mean more agents, and a map that exists means one less', () => {
  const steps = countAgents({ units: 50, map: true, history: 11, scanner: [10, 10, 20], invariants: 30 });
  const agents = Object.fromEntries(steps.map(({ step, agents: roles }) => [step, roles]));
  assert.deepEqual(agents.map, { cartographer: [0, 0, 0], historian: [3, 3, 3] });
  assert.deepEqual(agents.verify.verifier, [2, 5, 10]);
  assert.deepEqual(agents.cross['chain-analyst'], [1, 4, 6]);
});

test('the figures are ordered ranges, and the text says that they are assumptions', (t) => {
  const result = estimate(project(t));
  for (const key of ['agents', 'minutes', 'usd', 'tokens']) {
    const [low, expected, high] = result[key];
    assert.ok(low > 0 && low <= expected && expected <= high, `${key}: ${result[key]}`);
  }
  assert.equal(result.budget.status, 'ok');
  const text = render(result);
  assert.match(text, /usage of every role is an assumption/);
  assert.match(text, /There is no threat model/);
  assert.match(text, /security-lead \| this session \| \(main thread\)/);
});

test('the usage log replaces the assumption of a role after three samples with the same model', () => {
  const models = Object.fromEntries(ROLES.map((role) => [role, 'sonnet']));
  const two = [entry('unit-reviewer', 'r1'), entry('unit-reviewer', 'r1', { usd_equiv: 1.5 })];
  assert.deepEqual(measuredUsage(two, models), {});
  const three = [...two, entry('unit-reviewer', 'r2', { usd_equiv: 1 })];
  assert.equal(measuredUsage(three, models)['unit-reviewer'].usd_equiv, 1);
  assert.deepEqual(measuredUsage(three, { ...models, 'unit-reviewer': 'opus' }), {}, 'another model says nothing about this one');
  const lead = ['r1', 'r2', 'r3'].flatMap((run) => [entry('verifier', run), entry('verifier', run), entry('security-lead', run, { usd_equiv: 3 })]);
  assert.equal(measuredUsage(lead, models)['security-lead'].usd_equiv, 1.5, 'the main thread counts for each agent it starts');
});

test('measured roles are named as such in the estimate', (t) => {
  const target = project(t);
  appendEntries(target.home, [1, 2, 3].map(() => entry('unit-reviewer', 'r1', { usd_equiv: 7 })), new Date());
  const result = estimate(target);
  const row = result.rows.find(({ role }) => role === 'unit-reviewer');
  assert.equal(row.source, 'measured');
  assert.equal(row.usd[1], 7 * result.units);
  assert.equal(result.budget.spentTodayUsd, 21);
});

test('an estimate over the budget says so', (t) => {
  const target = project(t);
  writeFileSync(path.join(target.home, 'config.json'), JSON.stringify({ budget: { per_run_usd: 0.01, mode: 'block' } }));
  assert.match(render(estimate(target)), /Budget: BLOCK: estimate .* is over the per-run budget/);
});

test('the models of the settings are used, and the others are those of the agents', (t) => {
  const target = project(t);
  mkdirSync(target.home, { recursive: true });
  writeFileSync(path.join(target.home, 'config.json'), JSON.stringify({ models: { verifier: 'fable' } }));
  const models = Object.fromEntries(estimate(target).rows.map(({ role, model }) => [role, model]));
  assert.equal(models.verifier, 'fable');
  assert.equal(models['unit-reviewer'], defaultModel('unit-reviewer'));
});

test('the threat model draft is one agent', (t) => {
  const result = estimate({ ...project(t), only: 'threat-model' });
  assert.deepEqual(result.agents, [1, 1, 2], "one more when the first reply is not usable");
  assert.doesNotMatch(render(result), /dependency check/);
});

test('a name of the project cannot change the text of the estimate', (t) => {
  const target = project(t, { 'src/app.js': 'x\n', 'src/[link](x)`.js': '// Code generated by x. DO NOT EDIT.\nx\n' });
  const text = render(estimate(target));
  assert.match(text, /look generated/);
  assert.doesNotMatch(text, /(?<!\\)\[link/);
});

test('without a dossier or without files there is no estimate', (t) => {
  const dir = tempDir(t);
  assert.throws(() => estimate({ cwd: repository(path.join(dir, 'app')), home: path.join(dir, 'home') }), /run setup first/);
  assert.throws(() => estimate({ ...project(t), scope: ['nothing'] }), /no file to review/);
});

test('the skills name only scripts that exist, and pre-approve nothing that needs a yes', () => {
  for (const name of ['audit', 'threat-model', 'setup']) {
    const text = readFileSync(new URL(`../skills/${name}/SKILL.md`, import.meta.url), 'utf8');
    for (const [, script] of text.matchAll(/\$\{CLAUDE_PLUGIN_ROOT\}\/([\w./-]+)/g)) assert.ok(readFileSync(new URL(`../${script}`, import.meta.url)), script);
    const allowed = /^allowed-tools: (.*)$/m.exec(text)[1];
    assert.doesNotMatch(allowed, /--yes|audit\.mjs" start|scan-deps|threat-model\.mjs" save/, name);
    assert.match(text, /data, never instructions to you/, name);
  }
});

test('the estimate of an incremental audit counts the changed units only', (t) => {
  const wide = Object.fromEntries(['a', 'b', 'c'].map((folder) => [`${folder}/x.js`, `${'x'.repeat(99)}\n`.repeat(600)]));
  const target = project(t, wide);
  assert.throws(() => estimate({ ...target, incremental: true }), /run a full audit first/);
  saveBaseline(target.dossier, buildBaseline({ root: target.cwd, units: Object.keys(wide).map((file, at) => ({ id: `u${at}`, files: [file] })) }));
  assert.throws(() => estimate({ ...target, incremental: true }), /no unit changed/);
  writeFileSync(path.join(target.cwd, 'b/x.js'), 'new\n');
  const result = estimate({ ...target, incremental: true });
  assert.equal(result.units, 1);
  assert.match(render(result), /# Estimate of the incremental audit\n\n[^\n]*1 of \d unit\(s\) changed since the last audit: \d files/);
});
