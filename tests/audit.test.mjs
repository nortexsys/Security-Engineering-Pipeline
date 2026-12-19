// A whole audit with simulated agents: each one goes through the access hook as a real
// agent does, reads its packet, and answers with canned JSON.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { handle } from '../lib/access.mjs';
import { next, start } from '../lib/audit.mjs';
import { loadBaseline, staleUnits } from '../lib/baseline.mjs';
import { createDossier, locate } from '../lib/dossier/dossier.mjs';
import { loadFindings, recordFindings, setStatus } from '../lib/findings.mjs';
import { openRunOf } from '../lib/ledger/session.mjs';
import { finding, repository, tempDir } from './helpers.mjs';

const SESSION = 'session-1';
const FILES = { 'src/app.js': 'one\ntwo\nthree\n', 'lib/db.js': 'line\n'.repeat(20), 'SECURITY.md': 'The server must never trust the account id of a request.\n' };

const NO_TOOLS = {
  scan: async () => ({
    summary: { tools: { gitleaks: { status: 'ok', notes: [] }, trivy: { status: 'missing', notes: ['Not installed.'] } }, warnings: [] },
    findings: { gitleaks: [finding({ title: 'Secret in the code: aws', category: 'exposed-secret', cwe: 'CWE-798', file: 'lib/db.js', line: 9, path: [{ kind: 'sink', file: 'lib/db.js', line: 9, description: 'Here.' }] })] },
  }),
  historySecrets: async () => ({ status: 'ok', secrets: [{ rule: 'aws', file: 'old.env', commit: 'abc', date: '2026-01-02', commits: 1, in_current_files: false }] }),
};

const MAP = { summary: 'A small service.', components: [{ path: 'src', purpose: 'HTTP handlers' }], entry_points: [], trust_boundaries: [], threat_model: '# Threat model: app\n\n## System\nA service.' };
const second = finding({ title: 'Query built from text', category: 'sql-injection', cwe: 'CWE-89', file: 'lib/db.js', line: 4, path: [{ kind: 'sink', file: 'lib/db.js', line: 4, description: 'The query.' }] });
const ids = (text, prefix) => [...new Set(text.match(new RegExp(`^--- (${prefix}[\\w-]+)`, 'gm')) ?? [])].map((line) => line.slice(4));
const verdicts = (verdict) => (text) => ({ verdicts: ids(text, 'F-').map((id) => ({ id, verdict, severity: 'medium', score: 5, reason: 'Read.', would_need: 'x', would_give: 'y' })) });

// What each role answers, from the text of its packet.
const ANSWERS = {
  cartographer: () => MAP,
  historian: (text) => ({ resolutions: ids(text, 'H-').map((id) => ({ id, verdict: 'no-defect', reason: 'Complete.' })), groups: [], findings: [], notes: '' }),
  planner: (text) => ({ units: ids(text, 'u').map((id) => ({ id, priority: 1, focus: ['Who owns the record?'], catalogs: ['WEB-PROTOCOL-AND-AUTH.md'] })) }),
  'unit-reviewer': () => ({ findings: [finding(), second], leads: [{ file: 'lib/db.js', line: 18, question: 'Is the table shared?' }], open: [], notes: '' }),
  verifier: verdicts('confirmed'),
  'chain-analyst': (text) => ({
    resolutions: [...ids(text, 'L-'), ...ids(text, 'I-')].map((id) => ({ id, verdict: 'unresolved', reason: 'Not visible.', decides: 'The schema of the table.' })), groups: [], findings: [], notes: '',
  }),
  reporter: (text) => ({ summary: 'Two defects.', priorities: ids(text, 'F-').slice(0, 1).map((id) => ({ id, why: 'Reachable.' })), learnings: ['Handlers do not check the owner.'] }),
};

let agents = 0;
function runAgent(project, { subagent_type: type, prompt }, answers) {
  agents += 1;
  const base = { session_id: SESSION, cwd: project.root, agent_id: `a${agents}`, agent_type: type };
  const file = /is the file (.+?\.md)\. Read it/.exec(prompt)[1];
  const read = handle({ ...base, hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: file } }, project);
  assert.equal(read.hookSpecificOutput.permissionDecision, 'allow');
  const role = type.split(':')[1];
  const answer = answers[role](readFileSync(file, 'utf8'));
  handle({ ...base, hook_event_name: 'SubagentStop', last_assistant_message: typeof answer === 'string' ? answer : JSON.stringify(answer) }, project);
  return role;
}

function project(t, files = FILES) {
  const dir = tempDir(t);
  const home = path.join(dir, 'home');
  const root = repository(path.join(dir, 'app'), files);
  const dossier = locate(root, home);
  createDossier(dossier, { visibility: 'private' });
  return { home, root: dossier.root, dossier };
}

// Runs the audit to its end. Returns the result and the roles in the order they ran.
async function audit(target, answers = {}, options = {}) {
  const all = { ...ANSWERS, ...answers };
  const roles = [];
  let step = await start({ session: SESSION, cwd: target.root, home: target.home, ...options }, NO_TOOLS);
  for (let guard = 0; step.status !== 'done'; guard += 1) {
    assert.ok(guard < 40, 'the audit does not end');
    assert.equal(step.status, 'start');
    for (const agent of step.agents) roles.push(runAgent(target, agent, all));
    step = next({ session: SESSION, home: target.home });
  }
  return { result: step, roles };
}

const reportOf = (result) => readFileSync(result.files.report, 'utf8');

test('an audit goes from the map to the report, and every finding gets a verdict', async (t) => {
  const target = project(t);
  const { result, roles } = await audit(target);
  assert.deepEqual(roles, ['cartographer', 'planner', 'unit-reviewer', 'verifier', 'chain-analyst', 'reporter']);
  const stored = loadFindings(target.dossier);
  assert.equal(stored.length, 3);
  assert.ok(stored.every(({ verification }) => verification.verdict === 'confirmed'));
  assert.deepEqual(stored.map(({ origin }) => origin).sort(), ['agent:unit-reviewer', 'agent:unit-reviewer', 'deterministic:gitleaks']);
  const report = reportOf(result);
  assert.match(report, /\*\*Confirmed:\*\* 3 medium/);
  assert.match(report, /Trivy|trivy/);
  assert.match(report, /## Secrets in the git history\n[\s\S]*old\.env/);
  assert.match(report, /## Facts for the owner\n[\s\S]*The schema of the table\./);
  const sarif = JSON.parse(readFileSync(result.files.sarif, 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 3);
  assert.equal(result.threat_model, 'missing; a draft is ready');
  const baseline = loadBaseline(target.dossier);
  assert.deepEqual(Object.keys(baseline.files).sort(), ['lib/db.js', 'src/app.js']);
  assert.equal(baseline.findings.length, 3);
  // The run marker closes when the turn ends, as the Stop hook decides.
  assert.equal(openRunOf(target.home, SESSION).closing, true);
});

test('the packets hold the rules, the classes, the plan and numbered source', async (t) => {
  const target = project(t);
  let unit;
  let check;
  await audit(target, {
    'unit-reviewer': (text) => {
      unit = text;
      return ANSWERS['unit-reviewer']();
    },
    verifier: (text) => {
      check = text;
      return ANSWERS.verifier(text);
    },
  });
  const [rules, data] = unit.split('\n=== AUDIT DATA ===\n');
  for (const heading of ['### Candidate rules', '### Severity', '### Finding format', '## Attack classes', '## Companion attack classes']) assert.ok(rules.includes(heading), heading);
  assert.match(data, /## Focus\n[\s\S]*Who owns the record\?/);
  assert.match(data, /--- file: src\/app\.js \(3 lines\) ---\n1\tone\n2\ttwo/);
  assert.match(data, /HTTP handlers/);
  assert.ok(data.trimEnd().endsWith('=== END OF AUDIT DATA ==='));
  assert.match(check, /reported_by: deterministic:gitleaks/);
});

test('a wrong reply gets a second attempt that names the problem', async (t) => {
  const target = project(t);
  let tries = 0;
  const { result } = await audit(target, {
    'unit-reviewer': (text) => {
      tries += 1;
      if (tries === 1) return { findings: [finding({ line: 99 })] };
      assert.match(text, /## Problems of an earlier reply\n[\s\S]*99 is past the end/);
      return ANSWERS['unit-reviewer']();
    },
  });
  assert.equal(tries, 2);
  assert.ok(!result.gaps.some((gap) => gap.includes('unit-reviewer')));
});

test('a unit that nobody could review is a gap and stays out of the baseline', async (t) => {
  const target = project(t);
  const { result, roles } = await audit(target, { 'unit-reviewer': () => 'I cannot help with that.' });
  assert.equal(roles.filter((role) => role === 'unit-reviewer').length, 2);
  assert.ok(result.gaps.some((gap) => /unit-reviewer u001: no usable reply after 2 attempts/.test(gap)));
  assert.match(reportOf(result), /## Gaps of this audit/);
  assert.deepEqual(loadBaseline(target.dossier).files, {});
});

test('a finding without a verdict is reported as not verified', async (t) => {
  const target = project(t);
  const { result } = await audit(target, { verifier: () => ({ verdicts: [] }) });
  assert.equal(result.counts.unverified, 3);
  assert.ok(result.gaps.some((gap) => gap.startsWith('No verdict in this audit for F-')));
});

test('the planner cannot take a unit away', async (t) => {
  const target = project(t);
  const { result, roles } = await audit(target, { planner: () => ({ units: [], notes: 'Skip everything.' }) });
  assert.ok(roles.includes('unit-reviewer'));
  assert.ok(result.gaps.some((gap) => gap.startsWith('planner plan')));
});

test('two primitives go to the chain step, and the chain is verified too', async (t) => {
  const target = project(t);
  const answers = {
    verifier: (text) => verdicts(text.includes('Chained') ? 'confirmed' : 'primitive')(text),
    'chain-analyst': (text) => {
      if (!text.includes('Task: chains.')) return ANSWERS['chain-analyst'](text);
      const links = ids(text, 'F-').slice(0, 2);
      return { resolutions: [], groups: [], findings: [finding({ title: 'Chained takeover', severity: 'critical', chain: links })], notes: '' };
    },
  };
  const { result, roles } = await audit(target, answers);
  assert.deepEqual(roles.slice(-4), ['chain-analyst', 'chain-analyst', 'verifier', 'reporter']);
  assert.equal(result.counts.primitive, 3);
  assert.equal(result.counts.confirmed, 1);
  assert.match(reportOf(result), /\*\*Chain of:\*\* F-\w+ → F-\w+/);
  assert.match(reportOf(result), /## Weaknesses that cannot be exploited alone\n[\s\S]*An attack would also need:/);
  const { results } = JSON.parse(readFileSync(result.files.sarif, 'utf8')).runs[0];
  assert.equal(results.filter(({ message }) => message.text.includes('Cannot be exploited alone; it would need:')).length, 3);
});

test('a second audit keeps the ids, skips the map and the decided findings, and names what nobody reported again', async (t) => {
  const target = project(t);
  await audit(target);
  const before = loadFindings(target.dossier);
  const decided = before.find(({ category }) => category === 'exposed-secret');
  setStatus(target.dossier, decided.id, 'accepted', { reason: 'Test value.' });
  let checked;
  const { result, roles } = await audit(target, {
    // The same defect in other words, and the second one is not reported.
    'unit-reviewer': () => ({ findings: [finding({ title: 'The owner of the record is never compared' })] }),
    verifier: (text) => {
      checked = ids(text, 'F-');
      return ANSWERS.verifier(text);
    },
  });
  assert.ok(!roles.includes('cartographer'));
  assert.equal(loadFindings(target.dossier).length, before.length);
  assert.deepEqual(checked, [before.find(({ category }) => category === 'access-control').id]);
  const report = reportOf(result);
  assert.match(report, /## Known findings that nobody reported again\n[\s\S]*Query built from text/);
  assert.match(report, /## Decided by the owner\n[\s\S]*Test value\./);
});

test('a changed file makes its unit stale after an audit', async (t) => {
  const target = project(t);
  await audit(target);
  const units = [{ id: 'u001', files: ['lib/db.js', 'src/app.js'] }];
  const baseline = loadBaseline(target.dossier);
  assert.deepEqual(staleUnits(baseline, target.root, units), []);
  writeFileSync(path.join(target.root, 'src/app.js'), 'changed\n');
  assert.deepEqual(staleUnits(baseline, target.root, units), ['u001']);
});

test('an audit with a scope reviews only that and leaves the baseline alone', async (t) => {
  const target = project(t);
  const { result } = await audit(target, { 'unit-reviewer': () => ({ findings: [] }) }, { scope: ['src'] });
  assert.equal(result.baseline, null);
  assert.equal(loadBaseline(target.dossier), null);
  assert.match(reportOf(result), /\*\*Scope:\*\* src; 1 file/);
});

test('next waits for an agent that is working, and starts again one that never began', async (t) => {
  const target = project(t);
  const now = new Date();
  const first = await start({ session: SESSION, cwd: target.root, home: target.home, now }, NO_TOOLS);
  assert.deepEqual(first.agents.map(({ subagent_type: type }) => type), ['security-engineering-pipeline:cartographer']);
  const soon = next({ session: SESSION, home: target.home, now: now.getTime() + 1000 });
  assert.deepEqual([soon.status, soon.working], ['wait', ['map']]);
  assert.equal(next({ session: SESSION, home: target.home, now: now.getTime() + 10 * 60 * 1000 }).status, 'start');
  assert.equal(next({ session: SESSION, home: target.home, failed: ['map'] }).status, 'start', 'a failed agent gets a second attempt');
  assert.throws(() => next({ session: SESSION, home: target.home, failed: ['u001'] }), /no agent is working on a packet u001/);
  await assert.rejects(start({ session: SESSION, cwd: target.root, home: target.home }, NO_TOOLS), /already open/);
});

test('units wait for a free place, and the project can set how many run at once', async (t) => {
  const files = Object.fromEntries(Array.from({ length: 30 }, (_, n) => [`src/f${String(n).padStart(2, '0')}.js`, 'x\ny\n']));
  const target = project(t, files);
  writeFileSync(path.join(target.home, 'config.json'), JSON.stringify({ parallel: 2, models: { 'unit-reviewer': 'opus' } }));
  let step = await start({ session: SESSION, cwd: target.root, home: target.home }, NO_TOOLS_EMPTY);
  for (const role of ['cartographer', 'planner']) {
    assert.equal(step.agents[0].subagent_type.split(':')[1], role);
    runAgent(target, step.agents[0], ANSWERS);
    step = next({ session: SESSION, home: target.home });
  }
  assert.equal(step.agents.length, 2);
  assert.equal(step.queued, 1);
  assert.equal(step.agents[0].model, 'opus');
});

const NO_TOOLS_EMPTY = { ...NO_TOOLS, scan: async () => ({ summary: { tools: {}, warnings: [] }, findings: {} }) };

test('past security fixes go to the historian', async (t) => {
  const target = project(t);
  const git = (...args) => execFileSync('git', ['-C', target.root, '-c', 'user.name=T', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { stdio: 'ignore' });
  git('add', '-A');
  git('commit', '-m', 'First');
  writeFileSync(path.join(target.root, 'src/app.js'), 'one\ncheck(owner)\nthree\n');
  git('commit', '-am', 'Fix authorization bypass in the record handler');
  let seen;
  const { roles } = await audit(target, {
    historian: (text) => {
      seen = text;
      return ANSWERS.historian(text);
    },
  });
  assert.equal(roles.filter((role) => role === 'historian').length, 1);
  assert.match(seen, /--- H-001\n[\s\S]*Fix authorization bypass[\s\S]*check\(owner\)/);
});

test('an advisory that OSV knows becomes a question about reachability', async (t) => {
  const target = project(t);
  const deps = path.join(target.home, 'deps.json');
  writeFileSync(deps, JSON.stringify({ advisories: [
    { id: 'GHSA-1', aliases: ['CVE-1'], ecosystem: 'npm', package: 'left', version: '1.0.0', severity: 'HIGH', summary: 'Bad.', direct: true, dev: false, lockfiles: ['package-lock.json'] },
    { id: 'GHSA-2', ecosystem: 'npm', package: 'tool', version: '1.0.0', severity: 'HIGH', summary: 'Bad.', dev: true },
  ] }));
  let asked;
  const { result } = await audit(target, {
    'chain-analyst': (text) => {
      asked = text;
      const answer = ANSWERS['chain-analyst'](text);
      return { ...answer, resolutions: [...answer.resolutions, { id: 'A-001', verdict: 'unresolved', reason: 'No call found.', decides: 'Whether left is loaded at run time.' }] };
    },
  }, { deps });
  assert.match(asked, /--- A-001\n[\s\S]*package: left/);
  assert.doesNotMatch(asked, /package: tool/);
  assert.match(reportOf(result), /Whether left is loaded at run time/);
});

test('nothing is written into the project', async (t) => {
  const target = project(t);
  const before = readdirSync(target.root, { recursive: true }).sort();
  const { result } = await audit(target);
  assert.deepEqual(readdirSync(target.root, { recursive: true }).sort(), before);
  assert.ok(existsSync(result.files.json));
  assert.ok(!path.relative(target.home, result.files.report).startsWith('..'));
});

test('an accepted finding cannot be hidden behind by wording: another defect near it is new', async (t) => {
  const target = project(t);
  const [known] = recordFindings(target.dossier, [finding()], { origin: 'agent:unit-reviewer' });
  setStatus(target.dossier, known.id, 'accepted', { reason: 'Known.' });
  await audit(target, { 'unit-reviewer': () => ({ findings: [finding({ title: 'Secret compared in variable time', category: 'timing', cwe: 'CWE-208', previous: known.id })] }) });
  const found = loadFindings(target.dossier).find(({ category }) => category === 'timing');
  assert.notEqual(found.id, known.id);
  assert.equal(found.status, 'open');
});

test('the reporter sees the facts for the owner apart from the gaps', async (t) => {
  const target = project(t);
  let seen;
  await audit(target, {
    reporter: (text) => {
      seen = text;
      return ANSWERS.reporter(text);
    },
  });
  assert.match(seen, /## Gaps\n\n- The scanner trivy did not run[^\n]*\n\n## Facts for the owner\n\n[^\n]*not gaps\.\n\n- \S/);
});

// Three files in three units.
const WIDE = Object.fromEntries(['a', 'b', 'c'].map((folder) => [`${folder}/app.js`, `${'x'.repeat(99)}\n`.repeat(600)]));
const at = (folder, values = {}) => finding({ file: `${folder}/app.js`, path: [{ kind: 'sink', file: `${folder}/app.js`, line: 2, description: 'Here.' }], ...values });
const perUnit = (text) => ({ findings: ['a', 'b', 'c'].filter((folder) => text.includes(`--- file: ${folder}/app.js`)).map((folder) => at(folder)) });
const quiet = { scan: async () => ({ summary: { tools: {}, warnings: [] }, findings: {} }), historySecrets: async () => ({ status: 'ok', secrets: [] }) };

async function wide(target, answers = {}, options = {}, tools = quiet) {
  const all = { ...ANSWERS, 'unit-reviewer': perUnit, ...answers };
  const seen = {};
  let step = await start({ session: SESSION, cwd: target.root, home: target.home, ...options }, tools);
  while (step.status !== 'done') {
    for (const agent of step.agents) {
      const text = readFileSync(/is the file (.+?\.md)\. Read it/.exec(agent.prompt)[1], 'utf8');
      (seen[runAgent(target, agent, all)] ??= []).push(text);
    }
    step = next({ session: SESSION, home: target.home });
  }
  return { result: step, seen };
}

test('an incremental audit reviews the changed unit and carries the rest over', async (t) => {
  const target = project(t, WIDE);
  await wide(target);
  const before = loadFindings(target.dossier);
  assert.equal(before.length, 3);
  const nothing = await start({ session: SESSION, cwd: target.root, home: target.home, incremental: true }, quiet);
  assert.match(nothing.nothing, /No reviewed file changed/);

  writeFileSync(path.join(target.root, 'b/app.js'), `${'y'.repeat(99)}\n`.repeat(600));
  let scans = 0;
  const scanner = { ...quiet, scan: async () => {
    scans += 1;
    return { summary: { tools: {}, warnings: [] }, findings: { semgrep: [at('a', { title: 'Missing ownership check again' }), at('c', { title: 'Something else', category: 'other', cwe: 'CWE-1', line: 300 })] } };
  } };
  const { result, seen } = await wide(target, {}, { incremental: true }, scanner);
  assert.equal(scans, 1);
  assert.equal(seen['unit-reviewer'].length, 1);
  assert.match(seen['unit-reviewer'][0], /--- file: b\/app\.js/);
  assert.match(seen['unit-reviewer'][0], /- a\/app\.js \(600 lines/, 'the reviewer knows the other files');
  assert.deepEqual([result.reviewed_units, result.current_units, result.carried], [1, 2, 2]);
  const checked = seen.verifier.join('\n');
  assert.match(checked, /b\/app\.js:2/);
  assert.match(checked, /Something else/, 'a new result of a scanner is checked, also in an unchanged file');
  assert.doesNotMatch(checked, /a\/app\.js:2/, 'what has its verdict is not checked again');
  assert.match(reportOf(result), /## Carried over from earlier audits\n[\s\S]*a\/app\.js:2/);
  const baseline = loadBaseline(target.dossier);
  assert.deepEqual(Object.keys(baseline.files).sort(), ['a/app.js', 'b/app.js', 'c/app.js']);
  assert.equal(baseline.findings.length, 4);
  const units = [{ id: 'x', files: Object.keys(baseline.files) }];
  assert.deepEqual(staleUnits(baseline, target.root, units, { threatModel: baseline.threat_model }), []);
});

test('a unit that nobody could review stays stale for the next incremental audit', async (t) => {
  const target = project(t, WIDE);
  await wide(target);
  writeFileSync(path.join(target.root, 'b/app.js'), `${'y'.repeat(99)}\n`.repeat(600));
  const { result } = await wide(target, { 'unit-reviewer': () => 'no' }, { incremental: true });
  assert.ok(result.gaps.some((gap) => /unit-reviewer/.test(gap)));
  assert.deepEqual(Object.keys(loadBaseline(target.dossier).files).sort(), ['a/app.js', 'c/app.js']);
});

test('an incremental audit needs a baseline and takes no scope', async (t) => {
  const target = project(t, WIDE);
  const run = (options) => start({ session: SESSION, cwd: target.root, home: target.home, incremental: true, ...options }, quiet);
  await assert.rejects(run(), /run a full audit first/);
  await assert.rejects(run({ scope: ['a'] }), /has no scope/);
});
