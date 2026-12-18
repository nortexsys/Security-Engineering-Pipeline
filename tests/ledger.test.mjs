import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkBudget, loadBudget, spentOn } from '../lib/ledger/budget.mjs';
import { appendEntries, readEntries } from '../lib/ledger/ledger.mjs';
import { loadPricing, responseCost } from '../lib/ledger/pricing.mjs';
import { recordEvent } from '../lib/ledger/record.mjs';
import { readTranscript } from '../lib/ledger/transcript.mjs';
import { exportCsv, report } from '../lib/ledger/usage.mjs';
import { closeRun, openRun } from '../lib/run-context.mjs';
import { assistant, tempDir, writeTranscript } from './helpers.mjs';

const HOOK = fileURLToPath(new URL('../lib/ledger/hook.mjs', import.meta.url));
const RUN_CONTEXT = fileURLToPath(new URL('../lib/run-context.mjs', import.meta.url));
const T0 = Date.parse('2026-12-18T12:00:00Z');
const at = (seconds) => new Date(T0 + seconds * 1000);
const usage = (values) => ({ input: 0, output: 0, cache_write_5m: 0, cache_write_1h: 0, cache_read: 0, ...values });

// A home folder, a project and the two transcripts of one session.
function session(t) {
  const dir = tempDir(t);
  const home = path.join(dir, 'home');
  const main = path.join(dir, 's1.jsonl');
  const common = { session_id: 's1', transcript_path: main, cwd: dir };
  return {
    dir,
    home,
    main,
    agentStop: (id = 'a1', type = 'security-engineering-pipeline:diff-reviewer', extra = {}) => ({
      ...common, hook_event_name: 'SubagentStop', agent_id: id, agent_type: type,
      agent_transcript_path: path.join(dir, 's1', 'subagents', `agent-${id}.jsonl`), ...extra,
    }),
    event: (name, extra = {}) => ({ ...common, hook_event_name: name, ...extra }),
  };
}

test('transcript: a response repeated over several lines counts once', (t) => {
  const line = assistant('m1', { input: 10, output: 5, write5m: 3, write1h: 4, read: 7 });
  const file = writeTranscript(path.join(tempDir(t), 't.jsonl'), [line, line, line, assistant('m2', { input: 1 })]);
  const { responses, badLines } = readTranscript(file);
  assert.equal(badLines, 0);
  assert.deepEqual([...responses.keys()], ['m1', 'm2']);
  assert.deepEqual(responses.get('m1').usage, { ...usage({ input: 10, output: 5, cache_write_5m: 3, cache_write_1h: 4, cache_read: 7 }), fast: false });
});

test('transcript: skips corrupt, partial, foreign and synthetic lines', (t) => {
  const file = writeTranscript(path.join(tempDir(t), 't.jsonl'), [
    '{broken', 'null', { type: 'user', message: { content: 'hi' } }, '',
    assistant('s', { model: '<synthetic>' }), assistant('ok', { input: 1 }), '{"type":"assistant","mess',
  ]);
  const { responses, badLines } = readTranscript(file);
  assert.deepEqual([...responses.keys()], ['ok']);
  assert.equal(badLines, 2);
});

test('pricing: each kind of token has its own price', (t) => {
  const pricing = loadPricing(tempDir(t));
  const each = usage({ input: 1e6, output: 1e6, cache_write_5m: 1e6, cache_write_1h: 1e6, cache_read: 1e6 });
  assert.ok(Math.abs(responseCost(pricing, 'claude-sonnet-5-5', each) - 18.6) < 1e-9);
  assert.ok(Math.abs(responseCost(pricing, 'claude-opus-5-5', { ...each, fast: true }) - 74.4) < 1e-9);
});

test('pricing: long prompts, dated ids, unknown models and user overrides', (t) => {
  const home = tempDir(t);
  const pricing = loadPricing(home);
  assert.equal(responseCost(pricing, 'claude-haiku-5-5', usage({ cache_read: 100_000 })), 0.001);
  assert.ok(Math.abs(responseCost(pricing, 'claude-haiku-5-5', usage({ cache_read: 100_001 })) - 0.00500005) < 1e-12);
  assert.equal(responseCost(pricing, 'claude-haiku-4-5-20251001', usage({ input: 1e6 })), 1);
  assert.equal(responseCost(pricing, 'claude-opus-5-5[1m]', usage({ input: 1e6 })), 4);
  assert.equal(responseCost(pricing, 'other-model', usage({ input: 1 })), null);
  const price = { input: 1, output: 1, cache_write_5m: 1, cache_write_1h: 1, cache_read: 1 };
  writeFileSync(path.join(home, 'pricing.json'), JSON.stringify({ models: { 'other-model': price } }));
  assert.equal(responseCost(loadPricing(home), 'other-model', usage({ input: 1e6 })), 1);
  assert.equal(responseCost(loadPricing(home), 'claude-opus-5-5', usage({ input: 1e6 })), 4);
  writeFileSync(path.join(home, 'pricing.json'), JSON.stringify({ models: { 'other-model': { input: 1 } } }));
  assert.throws(() => loadPricing(home), /other-model needs a price for output/);
});

test('record: logs a subagent inside a run, one line per model', (t) => {
  const s = session(t);
  const run = openRun({ session: 's1', command: 'review-changes', cwd: s.dir, home: s.home, now: at(0) });
  const stop = s.agentStop();
  writeTranscript(stop.agent_transcript_path, [
    assistant('m1', { ts: at(1), input: 1e6 }),
    assistant('m2', { ts: at(2), model: 'claude-opus-5-5', output: 1e6, write1h: 10 }),
  ]);
  recordEvent(stop, { home: s.home, now: at(3) });
  const { entries } = readEntries(s.home);
  assert.equal(entries.length, 2);
  assert.deepEqual(entries.map((e) => [e.run_id, e.command, e.agent, e.model, e.usd_equiv]), [
    [run.run_id, 'review-changes', 'diff-reviewer', 'claude-sonnet-5-5', 2],
    [run.run_id, 'review-changes', 'diff-reviewer', 'claude-opus-5-5', 20.00008],
  ]);
  assert.equal(entries[1].cache_write, 10);
  assert.equal(entries[0].project, run.project);
});

test('record: a resumed subagent adds only its new responses', (t) => {
  const s = session(t);
  const stop = s.agentStop();
  const first = assistant('m1', { ts: at(1), input: 5 });
  writeTranscript(stop.agent_transcript_path, [first]);
  assert.equal(recordEvent(stop, { home: s.home }).length, 1);
  assert.equal(recordEvent(stop, { home: s.home }).length, 0);
  writeTranscript(stop.agent_transcript_path, [first, assistant('m2', { ts: at(9), input: 7 })]);
  assert.deepEqual(recordEvent(stop, { home: s.home }).map((e) => [e.input, e.run_id, e.command]), [[7, null, null]]);
});

test('record: a message written late is picked up at the next event', (t) => {
  const s = session(t);
  const stop = s.agentStop();
  const first = assistant('m1', { ts: at(1), input: 5 });
  writeTranscript(stop.agent_transcript_path, [first]);
  recordEvent({ ...stop, last_assistant_message: 'done' }, { home: s.home, settleMs: 0 });
  writeTranscript(stop.agent_transcript_path, [first, assistant('m2', { ts: at(2), input: 7, text: 'done' })]);
  assert.deepEqual(recordEvent(s.event('Stop'), { home: s.home }).map((e) => e.input), [7]);
});

test('record: ignores agents of others, and sessions that never used the plugin', (t) => {
  const s = session(t);
  writeTranscript(s.main, [assistant('m1', { ts: at(1), input: 5 })]);
  for (const type of ['Explore', '', 'other:diff-reviewer']) recordEvent(s.agentStop('a1', type), { home: s.home });
  recordEvent(s.agentStop('a1', null), { home: s.home });
  recordEvent(s.event('Stop'), { home: s.home });
  recordEvent(s.event('SessionEnd'), { home: s.home });
  assert.equal(existsSync(s.home), false);
});

test('record: counts the main thread only while a run is open', (t) => {
  const s = session(t);
  openRun({ session: 's1', command: 'audit', cwd: s.dir, home: s.home, now: at(10) });
  const lines = [
    assistant('before', { ts: at(5), input: 1 }),
    assistant('during', { ts: at(15), input: 10 }),
    assistant('side', { ts: at(16), input: 1000, sidechain: true }),
  ];
  writeTranscript(s.main, lines);
  assert.deepEqual(recordEvent(s.event('Stop'), { home: s.home, now: at(20) }).map((e) => [e.agent, e.input]), [['security-lead', 10]]);

  // The run goes on in the next turn; its closing turn counts up to its end.
  closeRun({ session: 's1', home: s.home });
  lines.push(assistant('closing', { ts: at(25), input: 100 }));
  writeTranscript(s.main, lines);
  assert.deepEqual(recordEvent(s.event('Stop'), { home: s.home, now: at(30) }).map((e) => e.input), [100]);

  lines.push(assistant('after', { ts: at(35), input: 5000 }));
  writeTranscript(s.main, lines);
  assert.deepEqual(recordEvent(s.event('Stop'), { home: s.home, now: at(40) }), []);
});

test('record: usage goes to the right one of two runs, and SessionEnd ends the last', (t) => {
  const s = session(t);
  const one = openRun({ session: 's1', command: 'audit', cwd: s.dir, home: s.home, now: at(0) });
  const two = openRun({ session: 's1', command: 'ask', cwd: s.dir, home: s.home, now: at(10) });
  writeTranscript(s.main, [assistant('m1', { ts: at(5), input: 1 }), assistant('m2', { ts: at(15), input: 2 })]);
  const lines = recordEvent(s.event('SessionEnd', { reason: 'other' }), { home: s.home, now: at(20) });
  assert.deepEqual(lines.map((e) => [e.run_id, e.input]), [[one.run_id, 1], [two.run_id, 2]]);
  assert.throws(() => closeRun({ session: 's1', home: s.home }), /no run is open/);
});

test('run context: rejects unsafe session ids and commands', (t) => {
  const home = tempDir(t);
  assert.throws(() => openRun({ session: '../x', command: 'audit', home }), /invalid session id/);
  assert.throws(() => openRun({ session: undefined, command: 'audit', home }), /invalid session id/);
  assert.throws(() => openRun({ session: 's1', command: 'a b', home }), /command name/);
});

test('hook: simultaneous subagents of one session are all logged', async (t) => {
  const s = session(t);
  const env = { ...process.env, SEP_HOME: s.home };
  const open = spawnSync(process.execPath, [RUN_CONTEXT, 'open', '--session', 's1', '--command', 'audit', '--cwd', s.dir], { env, encoding: 'utf8' });
  assert.match(open.stdout, /^r-\d{8}-\d{6}-audit\s$/, open.stderr);
  const codes = await Promise.all(Array.from({ length: 6 }, (_, i) => {
    const stop = s.agentStop(`a${i}`);
    writeTranscript(stop.agent_transcript_path, [assistant(`m${i}`, { ts: Date.now(), input: 1 })]);
    const child = spawn(process.execPath, [HOOK], { env, stdio: ['pipe', 'ignore', 'inherit'] });
    child.stdin.end(JSON.stringify(stop));
    return new Promise((resolve) => child.on('close', resolve));
  }));
  assert.deepEqual(codes, [0, 0, 0, 0, 0, 0]);
  const { entries, badLines } = readEntries(s.home);
  assert.equal(badLines, 0);
  assert.equal(entries.length, 6);
  assert.ok(entries.every((e) => e.run_id === open.stdout.trim()));
});

test('hook: a failure is reported with exit code 1, which does not block', () => {
  const result = spawnSync(process.execPath, [HOOK], { input: 'not json', encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /usage log/);
});

const entry = (values) => ({
  run_id: 'r', project: 'p', command: 'audit', agent: 'verifier', model: 'm', responses: 1,
  input: 1000, output: 1, cache_write: 2, cache_write_1h: 0, cache_read: 3, usd_equiv: 1.5, ...values,
});

test('usage: totals per period, unpriced models and unreadable lines', (t) => {
  const home = tempDir(t);
  const now = new Date(2026, 11, 18, 12);
  const day = (d) => new Date(2026, 11, d, 12);
  assert.match(report(home, now), /No usage logged/);
  appendEntries(home, [entry(), entry({ agent: 'planner', usd_equiv: null, model: 'mystery' })], now);
  appendEntries(home, [entry()], day(12));
  appendEntries(home, [entry()], day(11));
  appendEntries(home, [entry()], new Date(2026, 10, 30, 12));
  appendFileSync(path.join(home, 'ledger', '2026-12-18.jsonl'), '{broken\n');
  const [, today, week, month] = report(home, now).split('\n## ');
  assert.match(today, /\| All \| 2,000 \| 2 \| 4 \| 6 \| \$1\.50 \* \|/);
  assert.match(today, /\| verifier \| 1,000 /);
  assert.match(week, /2026-12-12 to 2026-12-18[^]*\| All \| 3,000 /);
  assert.match(month, /2026-12-01 to 2026-12-18[^]*\| All \| 4,000 /);
  assert.match(month, /left out of the USD figure: mystery/);
  assert.match(month, /Skipped 1 unreadable/);
});

test('usage: exports CSV with quoting', (t) => {
  const home = tempDir(t);
  appendEntries(home, [entry({ project: 'a,"b"' })]);
  const { file, count } = exportCsv(home);
  const [header, line] = readFileSync(file, 'utf8').split('\n');
  assert.equal(count, 1);
  assert.ok(header.startsWith('ts,run_id,project,command,agent,model,'));
  assert.ok(line.includes(',r,"a,""b""",audit,verifier,m,1,1000,1,2,0,3,1.5'));
});

test('budget: the user sets the ceiling and a project can only lower it', (t) => {
  const dir = tempDir(t);
  const home = path.join(dir, 'home');
  mkdirSync(path.join(dir, '.security'));
  mkdirSync(home);
  const project = (value) => writeFileSync(path.join(dir, '.security', 'config.json'), JSON.stringify(value));
  const user = (value) => writeFileSync(path.join(home, 'config.json'), JSON.stringify(value));
  const load = () => loadBudget(dir, home);

  assert.deepEqual(load(), { per_run_usd: 25, daily_usd: 40, mode: 'warn' });
  project({ scope: [] });
  assert.deepEqual(load(), { per_run_usd: 25, daily_usd: 40, mode: 'warn' });
  project({ budget: { per_run_usd: 5, mode: 'block' } });
  assert.deepEqual(load(), { per_run_usd: 5, daily_usd: 40, mode: 'block' });
  project({ budget: { per_run_usd: 1000, daily_usd: 1000, mode: 'off' } });
  assert.deepEqual(load(), { per_run_usd: 25, daily_usd: 40, mode: 'warn' });
  user({ budget: { per_run_usd: 100, mode: 'off' } });
  assert.deepEqual(load(), { per_run_usd: 100, daily_usd: 40, mode: 'off' });

  project({ budget: { mode: 'maybe' } });
  assert.throws(load, /mode/);
  project({ budget: { daily_usd: '40' } });
  assert.throws(load, /daily_usd/);
});

test('budget: compares the estimate with the run and with today', (t) => {
  const home = tempDir(t);
  appendEntries(home, [entry({ usd_equiv: 20 }), entry({ usd_equiv: null })]);
  const spentTodayUsd = spentOn(home);
  assert.equal(spentTodayUsd, 20);
  const check = (estimateUsd, mode = 'warn') =>
    checkBudget({ estimateUsd, spentTodayUsd, budget: { per_run_usd: 25, daily_usd: 40, mode } });
  assert.equal(check(20).status, 'ok');
  assert.deepEqual([check(21).status, check(21).reasons.length], ['warn', 1]);
  assert.deepEqual([check(26, 'block').status, check(26, 'block').reasons.length], ['block', 2]);
  assert.equal(check(1000, 'off').status, 'ok');
  assert.throws(() => check(NaN), /number/);
});
