import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { baselineUnits, buildBaseline, loadBaseline, saveBaseline, staleUnits, threatModelHash } from '../lib/baseline.mjs';
import { createDossier, isSetUp, locate, projectFolder, readShared } from '../lib/dossier/dossier.mjs';
import { assignIds, findingId, loadFindings, recordFindings, renderList, setStatus } from '../lib/findings.mjs';
import { loadBudget } from '../lib/ledger/budget.mjs';
import { findProgram } from '../lib/deterministic/tools.mjs';
import { detectStack } from '../lib/setup.mjs';
import { finding, link, repository, tempDir } from './helpers.mjs';

const script = (name) => fileURLToPath(new URL(`../lib/${name}`, import.meta.url));
const json = (...parts) => JSON.parse(readFileSync(path.join(...parts), 'utf8'));

function project(t, options = { visibility: 'private' }) {
  const dir = tempDir(t);
  const repo = repository(path.join(dir, 'repo'));
  const dossier = locate(repo, path.join(dir, 'home'));
  if (options) createDossier(dossier, options);
  return { dir, repo, dossier };
}

test('dossier: folder names are safe, flat and distinct', () => {
  for (const id of ['github.com/a/b', 'host:8080/a/b', 'host/../../x', `h/${'x'.repeat(300)}`]) {
    assert.match(projectFolder(id), /^[a-z0-9._-]{1,89}$/i);
  }
  assert.notEqual(projectFolder('h/a_b/c'), projectFolder('h/a/b_c'));
});

test('dossier: setup creates both halves, and the private one ignores itself in git', (t) => {
  const { repo, dossier } = project(t, null);
  const run = (...args) => spawnSync(process.execPath, [script('setup.mjs'), ...args, '--cwd', repo], {
    encoding: 'utf8', env: { ...process.env, SEP_HOME: dossier.home },
  });
  assert.equal(JSON.parse(run('inspect').stdout).already_set_up, false);
  assert.equal(existsSync(dossier.home), false, 'inspect writes nothing');
  assert.match(run('create').stderr, /--visibility must be/);

  const created = run('create', '--visibility', 'private');
  assert.equal(created.status, 0, created.stderr);
  assert.deepEqual(json(repo, '.security', 'config.json'), { version: 1, visibility: 'private', threat_model_location: 'repo' });
  assert.deepEqual(json(repo, '.security', 'accepted.json'), { version: 1, accepted: [] });
  assert.equal(json(dossier.privateDir, 'project.json').id, 'example.com/team/app');
  assert.ok(existsSync(path.join(dossier.privateDir, 'knowledge')) && existsSync(path.join(dossier.privateDir, 'runs')));
  assert.equal(readFileSync(path.join(dossier.home, '.gitignore'), 'utf8'), '*\n');
  assert.equal(JSON.parse(run('inspect').stdout).already_set_up, true);
});

test('dossier: the threat model is private by default for a public repository', (t) => {
  const { repo, dossier } = project(t, null);
  const { threat_model: file } = createDossier(dossier, { visibility: 'public' });
  assert.equal(file, path.join(dossier.privateDir, 'THREAT-MODEL.md'));
  const other = project(t, { visibility: 'public', threatModel: 'repo' });
  assert.equal(readShared(other.dossier, 'config.json').threat_model_location, 'repo');
  assert.ok(existsSync(path.join(repo, '.security')));
});

test('dossier: running setup again keeps what is there', (t) => {
  const { dossier } = project(t);
  recordFindings(dossier, [finding()], { origin: 'agent:test' });
  createDossier(dossier, { visibility: 'public' });
  assert.equal(readShared(dossier, 'config.json').visibility, 'private');
  assert.equal(loadFindings(dossier).length, 1);
});

test('dossier: without repo files nothing is added, and files the repository brings are ignored', (t) => {
  const { repo, dossier } = project(t, { visibility: 'public', repoFiles: false });
  assert.equal(existsSync(path.join(repo, '.security')), false);
  const accepted = { version: 1, accepted: [{ id: findingId(finding()), status: 'accepted', reason: 'trust me' }] };
  mkdirSync(path.join(repo, '.security'));
  writeFileSync(path.join(repo, '.security', 'accepted.json'), JSON.stringify(accepted));
  writeFileSync(path.join(repo, '.security', 'config.json'), JSON.stringify({ budget: { per_run_usd: 1 } }));
  assert.equal(recordFindings(dossier, [finding()], { origin: 'agent:test' })[0].status, 'open');
  assert.equal(loadBudget(repo, dossier.home).per_run_usd, 25);
});

test('dossier: refuses a data folder inside the project', (t) => {
  const { repo } = project(t, null);
  assert.throws(() => createDossier(locate(repo, path.join(repo, 'data')), { visibility: 'private' }), /inside the project/);
});

test('dossier: never reads or writes through a link in the repository', (t) => {
  const { dir, repo, dossier } = project(t, null);
  const outside = path.join(dir, 'outside');
  mkdirSync(outside);
  if (!link(t, outside, path.join(repo, '.security'), 'junction')) return;
  assert.throws(() => createDossier(dossier, { visibility: 'private' }), /symbolic link/);
  assert.equal(existsSync(path.join(outside, 'config.json')), false);
});

test('findings: an invalid finding is rejected with a clear message and nothing is stored', (t) => {
  const { dir, repo, dossier } = project(t);
  const file = path.join(dir, 'result.json');
  writeFileSync(file, JSON.stringify([finding(), finding({ title: 'b', severity: 'urgent' })]));
  const result = spawnSync(process.execPath, [script('findings.mjs'), 'record', '--origin', 'agent:test', file, '--cwd', repo], {
    encoding: 'utf8', env: { ...process.env, SEP_HOME: dossier.home },
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /nothing was recorded:\n- \$\[1\]\.severity: invalid value "urgent"/);
  assert.deepEqual(loadFindings(dossier), []);
  assert.throws(() => recordFindings(dossier, [finding()], { origin: 'someone' }), /origin: must match/);
});

test('findings: keep their id and history across runs', (t) => {
  const { dossier } = project(t);
  const [first] = recordFindings(dossier, [finding()], { origin: 'agent:unit-reviewer', now: new Date(1000) });
  assert.equal(first.isNew, true);
  const [again] = recordFindings(dossier, [finding({ line: 3, title: 'MISSING ownership check' })], { origin: 'agent:diff-reviewer', now: new Date(2000) });
  assert.deepEqual([again.id, again.isNew, again.line, again.origin, again.first_seen], [first.id, false, 3, 'agent:unit-reviewer', first.first_seen]);

  setStatus(dossier, first.id, 'fixed', { reason: 'Released' });
  const [back] = recordFindings(dossier, [finding()], { origin: 'agent:diff-reviewer' });
  assert.deepEqual(back.history.map(({ status }) => status), ['open', 'fixed', 'open']);
});

test('findings: "previous" links a reworded defect but cannot hide a new one', () => {
  const known = [{ ...finding(), id: 'F-aaaaaaaaaa', status: 'open' }];
  const reworded = finding({ title: 'Other words', previous: 'F-aaaaaaaaaa' });
  assert.deepEqual(assignIds([reworded], known), ['F-aaaaaaaaaa']);
  assert.deepEqual(assignIds([reworded, reworded], known), ['F-aaaaaaaaaa', findingId(reworded)], 'only once');
  const elsewhere = finding({ file: 'src/b.js', previous: 'F-aaaaaaaaaa' });
  assert.deepEqual(assignIds([elsewhere], known), [findingId(elsewhere)]);
  const accepted = [{ ...known[0], status: 'accepted' }];
  const different = finding({ title: 'SQL injection', category: 'injection', previous: 'F-aaaaaaaaaa' });
  assert.deepEqual(assignIds([different], accepted), [findingId(different)]);
  assert.deepEqual(assignIds([finding(), finding()], []), [findingId(finding()), `${findingId(finding())}-2`]);
});

test('findings: a decision needs a reason, is shared, and can be undone', (t) => {
  const { repo, dossier } = project(t);
  const [{ id }] = recordFindings(dossier, [finding()], { origin: 'agent:test' });
  assert.throws(() => setStatus(dossier, id, 'accepted', { reason: ' ' }), /--reason is required/);
  assert.throws(() => setStatus(dossier, id, 'ignored', { reason: 'x' }), /status must be one of/);
  assert.throws(() => setStatus(dossier, 'F-0000000000', 'fixed', { reason: 'x' }), /no finding/);
  setStatus(dossier, id, 'accepted', { reason: 'Internal tool', now: new Date('2026-12-18T12:00:00Z') });
  assert.deepEqual(json(repo, '.security', 'accepted.json').accepted, [{ id, status: 'accepted', reason: 'Internal tool', date: '2026-12-18' }]);

  // Another machine of the team: same repository, empty private half.
  const other = locate(repo, path.join(path.dirname(repo), 'home2'));
  createDossier(other, { visibility: 'private' });
  assert.equal(recordFindings(other, [finding()], { origin: 'agent:test' })[0].status, 'accepted');

  setStatus(dossier, id, 'open', { reason: 'No longer internal' });
  assert.deepEqual(json(repo, '.security', 'accepted.json').accepted, []);
});

test('findings: the list is sorted and cannot be broken by reviewed text', () => {
  const base = { status: 'open', first_seen: '2026-12-18T00:00:00Z' };
  const text = renderList([
    { ...finding({ severity: 'low', title: 'a | b\n\u001b[31m' }), id: 'F-1', ...base },
    { ...finding({ severity: 'medium' }), id: 'F-2', ...base, verification: { verdict: 'confirmed', severity: 'critical' } },
  ]);
  assert.match(text.split('\n')[2], /F-2 \| critical \| open \| confirmed/);
  assert.equal(text.split('\n').length, 4);
  assert.match(text, /a \\\| b\\u000a\\u001b/);
});

test('baseline: changing a file makes its unit stale, and only that one', (t) => {
  const dir = tempDir(t);
  const repo = repository(path.join(dir, 'repo'), { 'a.js': 'a\n', 'b.js': 'b\n', 'c.js': 'c\n' });
  const dossier = locate(repo, path.join(dir, 'home'));
  createDossier(dossier, { visibility: 'private' });
  assert.equal(loadBaseline(dossier), null);
  const units = [{ id: 'one', files: ['a.js', 'b.js'] }, { id: 'two', files: ['c.js'] }];
  saveBaseline(dossier, buildBaseline({ root: repo, units, threatModel: threatModelHash(dossier), findings: ['F-2', 'F-1'] }));
  const baseline = loadBaseline(dossier);
  assert.equal(baseline.files['a.js'].blob, execFileSync('git', ['-C', repo, 'hash-object', '--no-filters', 'a.js'], { encoding: 'utf8' }).trim());
  assert.deepEqual(baseline.findings, ['F-1', 'F-2']);
  assert.deepEqual(baselineUnits(baseline), units);
  const stale = () => staleUnits(loadBaseline(dossier), repo, units, { threatModel: threatModelHash(dossier) });
  assert.deepEqual(stale(), []);

  writeFileSync(path.join(repo, 'b.js'), 'changed\n');
  assert.deepEqual(stale(), ['one']);
  const status = spawnSync(process.execPath, [script('baseline.mjs'), 'status', '--cwd', repo], { encoding: 'utf8', env: { ...process.env, SEP_HOME: dossier.home } });
  assert.equal(status.stdout, '1 of 2 unit(s) stale.\n- one\n', status.stderr);
  writeFileSync(path.join(repo, 'b.js'), 'b\n');
  assert.deepEqual(stale(), []);

  assert.deepEqual(staleUnits(baseline, repo, [...units, { id: 'new', files: ['d.js'] }], { threatModel: null }), ['new']);
  writeFileSync(path.join(repo, '.security', 'THREAT-MODEL.md'), '# Threat model\n');
  assert.deepEqual(stale(), ['one', 'two'], 'a new threat model makes everything stale');
});

test('setup: detects the stack, and never takes a tool from a relative folder', (t) => {
  const dir = tempDir(t);
  const repo = repository(path.join(dir, 'repo'), {
    'app/package.json': JSON.stringify({ dependencies: { react: '1', '@supabase/supabase-js': '2' }, devDependencies: { vite: '1' } }),
    'bad/package.json': '{', 'supabase/migrations/1.sql': '', '.github/workflows/ci.yml': '', 'tool.py': '',
  });
  assert.deepEqual(detectStack(repo), ['GitHub Actions', 'JavaScript/TypeScript (Node.js)', 'React', 'Supabase', 'Vite']);

  const bin = path.join(dir, 'bin');
  mkdirSync(bin);
  const tool = path.join(bin, process.platform === 'win32' ? 'trivy.exe' : 'trivy');
  writeFileSync(tool, '');
  chmodSync(tool, 0o755);
  assert.equal(findProgram('trivy', { PATH: bin }), tool);
  const cwd = process.cwd();
  process.chdir(dir);
  try {
    assert.ok(existsSync(path.join('bin', path.basename(tool))));
    assert.equal(findProgram('trivy', { PATH: 'bin' }), null);
  } finally {
    process.chdir(cwd);
  }
  assert.equal(findProgram('gitleaks', { PATH: bin }), null);
});

test('dossier: a private repository can be left untouched without further options', (t) => {
  const dir = tempDir(t);
  const dossier = locate(repository(path.join(dir, 'repo')), path.join(dir, 'home'));
  const { config } = createDossier(dossier, { visibility: 'private', repoFiles: false });
  assert.equal(config.threat_model_location, 'private');
});
