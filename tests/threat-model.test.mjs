import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { handle } from '../lib/access.mjs';
import { next, start } from '../lib/audit.mjs';
import { createDossier, locate } from '../lib/dossier/dossier.mjs';
import { writeAtomic } from '../lib/files.mjs';
import { problems, save, status } from '../lib/threat-model.mjs';
import { repository, tempDir } from './helpers.mjs';

const MODEL = '# Threat model: app\n\n## Surfaces\n### S1 HTTP\n- paths: `src/**`\n- reached by: P1 (assumed)\n';

function project(t, visibility = 'public') {
  const dir = tempDir(t);
  const home = path.join(dir, 'home');
  const dossier = locate(repository(path.join(dir, 'app')), home);
  createDossier(dossier, { visibility });
  return { cwd: dossier.root, home, dossier };
}

test('one agent drafts the threat model, without scanners, and nothing is in force yet', async (t) => {
  const target = project(t);
  const noScan = { scan: () => assert.fail('no scan'), historySecrets: () => assert.fail('no scan') };
  const step = await start({ session: 's', only: 'threat-model', ...target }, noScan);
  assert.equal(step.agents.length, 1);
  const [{ subagent_type: type, prompt }] = step.agents;
  assert.equal(type, 'security-engineering-pipeline:cartographer');
  const base = { session_id: 's', cwd: target.cwd, agent_id: 'a', agent_type: type };
  const file = /is the file (.+?\.md)\. Read it/.exec(prompt)[1];
  handle({ ...base, hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: file } }, target);
  const map = { summary: 'A service.', components: [{ path: 'src', purpose: 'Code' }], entry_points: [], trust_boundaries: [], threat_model: MODEL };
  handle({ ...base, hook_event_name: 'SubagentStop', last_assistant_message: JSON.stringify(map) }, target);
  const done = next({ session: 's', home: target.home });
  assert.equal(done.status, 'done');
  assert.equal(readFileSync(done.draft, 'utf8'), MODEL);
  const now = status(target);
  assert.equal(now.current, null);
  assert.deepEqual(now.draft.assumed, ['- reached by: P1 (assumed)']);
  assert.deepEqual(now.draft.problems, []);
});

test('save puts the draft in the place of the settings and keeps the old text', (t) => {
  for (const [visibility, inside] of [['public', false], ['private', true]]) {
    const target = project(t, visibility);
    const { draft_file: draft, file, in_repository: inRepository } = status(target);
    assert.equal(inRepository, inside);
    assert.throws(() => save(target), /no draft/);
    writeAtomic(draft, MODEL);
    assert.deepEqual(save(target), { file, previous: null });
    assert.equal(existsSync(path.join(target.cwd, '.security', 'THREAT-MODEL.md')), inside);
    writeFileSync(draft, `${MODEL}- input: files\n`);
    assert.throws(() => save(target), /use --replace/);
    const { previous } = save({ ...target, replace: true });
    assert.equal(readFileSync(previous, 'utf8'), MODEL);
    assert.match(readFileSync(file, 'utf8'), /input: files/);
  }
});

test('a surface that matches no file, or has no paths, is named', () => {
  assert.deepEqual(problems(MODEL, ['src/app.js']), []);
  assert.match(problems(MODEL, ['lib/app.js'])[0], /S1: no file matches src/);
  assert.match(problems('## Surfaces\n### S1 HTTP\n- input: x\n', [])[0], /S1 has no "- paths:"/);
  assert.match(problems('# Nothing\n', [])[0], /no surface/);
  assert.match(problems(`${MODEL}${'x\n'.repeat(300)}`, ['src/a.js'])[0], /keep it under 250/);
});
