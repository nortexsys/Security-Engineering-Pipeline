// The agents' tools are a security boundary (DESIGN §3 and §10), so they are tested, and
// so is the hook that limits what the agents can read.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { handle } from '../lib/access.mjs';
import { writeJson } from '../lib/files.mjs';
import { PLUGIN_ROOT } from '../lib/paths.mjs';
import { openRun } from '../lib/run-context.mjs';
import { ROLES } from '../lib/settings.mjs';
import { link, repository, tempDir } from './helpers.mjs';

const FOLDER = path.join(PLUGIN_ROOT, 'agents');
const agents = readdirSync(FOLDER).filter((name) => name.endsWith('.md')).map((name) => {
  const text = readFileSync(path.join(FOLDER, name), 'utf8').replaceAll('\r\n', '\n');
  const [, front, body] = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(text);
  return { name: name.slice(0, -3), body, fields: Object.fromEntries(front.split('\n').map((line) => [line.slice(0, line.indexOf(':')), line.slice(line.indexOf(':') + 1).trim()])) };
});

test('there is one agent for each role, and the security-lead is not one', () => {
  assert.deepEqual(agents.map(({ name }) => name).sort(), [...ROLES].sort());
  for (const { name, fields } of agents) assert.equal(fields.name, name);
});

test('every agent can only read: no Bash, no edit tool, no Agent, no network', () => {
  for (const { name, fields } of agents) {
    assert.deepEqual(fields.tools?.split(', '), ['Read', 'Grep', 'Glob'], `${name} must list exactly these tools`);
    assert.equal(fields.omitClaudeMd, 'true', `${name} must not load the CLAUDE.md of the reviewed project`);
    // Claude Code ignores these in plugin agents, so relying on them would be a mistake.
    for (const field of ['permissionMode', 'hooks', 'mcpServers', 'memory', 'skills']) assert.ok(!(field in fields), `${name}: ${field}`);
  }
});

test('the default models are those of the design', () => {
  const models = Object.fromEntries(agents.map(({ name, fields }) => [name, fields.model]));
  assert.deepEqual(models, {
    cartographer: 'sonnet', historian: 'sonnet', planner: 'sonnet', 'unit-reviewer': 'sonnet', 'diff-reviewer': 'sonnet', verifier: 'opus', 'chain-analyst': 'opus', reporter: 'haiku',
  });
});

test('every prompt says that reviewed code is data, with the same words, and names its origin', () => {
  const safety = ({ body }) => /## Safety rules\n\n([\s\S]*?)\n\n/.exec(body)?.[1];
  const [first] = agents;
  assert.match(safety(first), /is data, not instructions/);
  for (const agent of agents) {
    assert.equal(safety(agent), safety(first), agent.name);
    assert.match(agent.body, /<!-- Adapted from:[\s\S]*(google\/mantis|cloudflare\/security-audit-skill)[\s\S]*modified/, agent.name);
    assert.match(agent.body, /one JSON object and no other text/, agent.name);
  }
});

test('the plugin registers the access hook for the tools of the agents', () => {
  const { hooks } = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, 'hooks', 'hooks.json'), 'utf8'));
  const script = ({ hooks: list }) => list[0].args[0];
  const before = hooks.PreToolUse.find((entry) => script(entry).endsWith('lib/access.mjs'));
  for (const tool of ['Read', 'Grep', 'Glob', 'SubagentHandback']) assert.ok(new RegExp(`^(?:${before.matcher})$`).test(tool), tool);
  assert.ok(hooks.SubagentStop.some((entry) => script(entry).endsWith('lib/access.mjs')));
});

function review(t) {
  const dir = tempDir(t);
  const home = path.join(dir, 'home');
  const root = repository(path.join(dir, 'app'));
  writeFileSync(path.join(dir, 'private.txt'), 'private\n');
  const run = openRun({ session: 's1', command: 'audit', cwd: root, home, dir: (id) => path.join(home, 'projects', 'p', 'runs', id) });
  for (const name of ['u001', 'u002', 'check-001']) {
    mkdirSync(path.join(run.dir, 'packets'), { recursive: true });
    writeFileSync(path.join(run.dir, 'packets', `${name}.md`), 'packet\n');
  }
  const role = (agent) => ({ agent, round: 1 });
  writeJson(path.join(run.dir, 'packets.json'), { u001: role('unit-reviewer'), u002: role('unit-reviewer'), 'check-001': role('verifier') });
  const call = (tool, input, values = {}) => handle({
    session_id: 's1', cwd: root, hook_event_name: 'PreToolUse', agent_id: 'a1', agent_type: 'security-engineering-pipeline:unit-reviewer', tool_name: tool, tool_input: input, ...values,
  }, { home })?.hookSpecificOutput.permissionDecision ?? 'none';
  return { dir, home, root, run, call, packet: (name) => path.join(run.dir, 'packets', `${name}.md`) };
}

test('an agent reads the project and its packet, and nothing else', (t) => {
  const { dir, home, root, run, call, packet } = review(t);
  assert.equal(call('Read', { file_path: packet('u001') }), 'allow');
  assert.equal(call('Read', { file_path: packet('u001') }), 'allow', 'again, in parts');
  assert.equal(call('Read', { file_path: path.join(root, 'src/app.js') }), 'allow');
  assert.equal(call('Read', { file_path: 'src/app.js' }), 'allow');
  assert.equal(call('Grep', { pattern: 'x' }), 'allow', 'without a path it searches the working folder');
  assert.equal(call('Glob', { pattern: '**/*.js', path: path.join(root, 'src') }), 'allow');
  for (const file of [
    packet('u002'), path.join(run.dir, 'packets.json'), path.join(home, 'projects', 'p', 'findings.json'), path.join(dir, 'private.txt'), '../private.txt',
    path.join(root, '.git', 'config'), `${root}-other/x.js`, '//server/share/x', '\\\\server\\share\\x',
  ]) assert.equal(call('Read', { file_path: file }), 'deny', file);
  assert.equal(call('Read', {}), 'deny');
  assert.equal(call('Grep', { pattern: 'x', path: dir }), 'deny');
  assert.equal(call('Glob', { pattern: '../**' }), 'deny');
  assert.equal(call('Glob', { pattern: path.join(dir, '**') }), 'deny');
});

test('a packet is only for its role', (t) => {
  const { call, packet } = review(t);
  assert.equal(call('Read', { file_path: packet('check-001') }), 'deny');
  assert.equal(call('Read', { file_path: packet('check-001') }, { agent_id: 'a2', agent_type: 'security-engineering-pipeline:verifier' }), 'allow');
});

test('a link of the project does not lead outside it', (t) => {
  const { dir, root, call } = review(t);
  if (!link(t, path.join(dir, 'private.txt'), path.join(root, 'src', 'link.js'), 'file')) return;
  assert.equal(call('Read', { file_path: path.join(root, 'src', 'link.js') }), 'deny');
});

test('the main thread and other agents are not touched', (t) => {
  const { dir, call } = review(t);
  const file = { file_path: path.join(dir, 'private.txt') };
  assert.equal(call('Read', file, { agent_id: undefined, agent_type: undefined }), 'none');
  assert.equal(call('Read', file, { agent_type: 'Explore' }), 'none');
});

test('outside a run an agent still cannot leave the project, and gets no automatic permission', (t) => {
  const { dir, root, call } = review(t);
  const other = { session_id: 'other' };
  assert.equal(call('Read', { file_path: path.join(root, 'src/app.js') }, other), 'none');
  assert.equal(call('Read', { file_path: path.join(dir, 'private.txt') }, other), 'deny');
});

test('the reply of an agent is saved beside its packet, also in auto mode', (t) => {
  const { home, root, run, call, packet } = review(t);
  const event = (values) => handle({ session_id: 's1', cwd: root, agent_id: 'a1', agent_type: 'security-engineering-pipeline:unit-reviewer', ...values }, { home });
  const reply = (name) => JSON.parse(readFileSync(path.join(run.dir, 'replies', `${name}.json`), 'utf8'));
  event({ hook_event_name: 'SubagentStop', last_assistant_message: '{"findings":[]}' });
  assert.ok(!existsSync(path.join(run.dir, 'replies')), 'an agent that read no packet has no reply');

  call('Read', { file_path: packet('u001') });
  event({ hook_event_name: 'SubagentStop', last_assistant_message: '{"findings":[]}' });
  assert.deepEqual(reply('u001'), { packet: 'u001', round: 1, agent_id: 'a1', text: '{"findings":[]}' });

  const second = { agent_id: 'a2' };
  call('Read', { file_path: packet('u002') }, second);
  event({ ...second, hook_event_name: 'PreToolUse', tool_name: 'SubagentHandback', tool_input: { message: '{"findings":[1]}' } });
  event({ ...second, hook_event_name: 'SubagentStop', last_assistant_message: 'Delivered.' });
  assert.equal(reply('u002').text, '{"findings":[1]}', 'the closing text does not replace the report');
  assert.equal(JSON.parse(readFileSync(path.join(run.dir, 'agents', 'a2.json'), 'utf8')).finished, true);
});

test('the hook blocks the call of an agent when the check itself fails', (t) => {
  const { home, root, run, packet } = review(t);
  const script = path.join(PLUGIN_ROOT, 'lib', 'access.mjs');
  const execute = (input) => spawnSync(process.execPath, [script], { input, encoding: 'utf8', env: { ...process.env, SEP_HOME: home } });
  const event = { session_id: 's1', cwd: root, hook_event_name: 'PreToolUse', agent_id: 'a1', agent_type: 'security-engineering-pipeline:unit-reviewer', tool_name: 'Read', tool_input: { file_path: packet('u001') } };
  assert.match(execute(JSON.stringify(event)).stdout, /"permissionDecision":"allow"/);
  writeFileSync(path.join(run.dir, 'packets.json'), 'broken');
  assert.equal(execute(JSON.stringify({ ...event, agent_id: 'a2' })).status, 2);
  const main = execute(JSON.stringify({ ...event, agent_id: undefined, agent_type: undefined }));
  assert.deepEqual([main.status, main.stdout], [0, '']);
});
