import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { context, logAnswer } from '../lib/ask.mjs';
import { saveMap } from '../lib/audit.mjs';
import { buildBaseline, saveBaseline } from '../lib/baseline.mjs';
import { createDossier, locate, threatModelPath } from '../lib/dossier/dossier.mjs';
import { recordFindings, setVerifications } from '../lib/findings.mjs';
import { openRunOf } from '../lib/ledger/session.mjs';
import { openRun } from '../lib/run-context.mjs';
import { finding, link, repository, tempDir } from './helpers.mjs';

function project(t) {
  const dir = tempDir(t);
  const home = path.join(dir, 'home');
  const root = repository(path.join(dir, 'app'), { 'src/app.js': 'one\ntwo\n', 'src2/x.js': 'x\ny\n', 'lib/db.js': 'x\ny\n' });
  const dossier = locate(root, home);
  createDossier(dossier, { visibility: 'private' });
  return { cwd: root, home, dossier };
}

test('the context holds what the dossier knows about the named paths, and no more', (t) => {
  const target = project(t);
  const at = (file) => finding({ title: `Defect in ${file}`, file, path: [{ kind: 'sink', file, line: 1, description: 'Here.' }] });
  const [first] = recordFindings(target.dossier, ['src/app.js', 'src2/x.js', 'lib/db.js'].map(at), { origin: 'agent:unit-reviewer' });
  setVerifications(target.dossier, { [first.id]: { verdict: 'confirmed', severity: 'critical', score: 9, reason: 'Read it.' } });
  saveMap(target.dossier, [], null, { summary: 'A service.', components: [{ path: 'src/', purpose: 'handlers' }, { path: 'lib/', purpose: 'storage' }], entry_points: [], trust_boundaries: [] });
  saveBaseline(target.dossier, buildBaseline({ root: target.cwd, units: [{ id: 'u1', files: ['src/app.js', 'lib/db.js'] }] }));
  writeFileSync(path.join(target.cwd, 'src/app.js'), 'changed\n');
  writeFileSync(threatModelPath(target.dossier), '# Threat model\n\nTenants must not read each other.\n');
  const text = context({ ...target, paths: ['src'] });
  assert.match(text, /Tenants must not read each other/);
  assert.match(text, /Defect in src\/app\.js[\s\S]*severity: critical[\s\S]*verdict: confirmed/);
  assert.doesNotMatch(text, /src2|lib\/db\.js|storage/);
  assert.match(text, /handlers/);
  assert.match(text, /read 1 file\(s\) here; 1 of them changed since/);
  assert.match(context(target), /lib\/db\.js/, 'without a path, everything');
  assert.throws(() => context({ ...target, paths: ['../other'] }), /outside the project/);
});

test('a project that is reached by a link has the same paths', (t) => {
  const target = project(t);
  const other = path.join(tempDir(t), 'link');
  if (!link(t, target.cwd, other, 'junction')) return;
  recordFindings(target.dossier, [finding()], { origin: 'agent:unit-reviewer' });
  for (const paths of [['src'], [path.join(other, 'src', 'app.js')]]) assert.match(context({ ...target, cwd: other, paths }), /Missing ownership check/);
});

test('without a dossier there is an answer, not an error', (t) => {
  const dir = tempDir(t);
  assert.match(context({ cwd: repository(path.join(dir, 'app')), home: path.join(dir, 'home') }), /has no dossier/);
});

test('an answer is logged as its own run, and does not end a review that is open', (t) => {
  const target = project(t);
  assert.equal(logAnswer({ session: 's1', ...target }), true);
  assert.deepEqual([openRunOf(target.home, 's1').command, openRunOf(target.home, 's1').closing], ['ask', true]);
  openRun({ session: 's2', command: 'audit', cwd: target.cwd, home: target.home, dir: (id) => path.join(target.home, id) });
  assert.equal(logAnswer({ session: 's2', ...target }), false);
  assert.equal(openRunOf(target.home, 's2').command, 'audit');
});
