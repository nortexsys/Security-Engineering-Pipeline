#!/usr/bin/env node
// Hook entry point for the agents of this plugin (DESIGN §10). Claude Code ignores
// `hooks` and `permissionMode` in plugin agents, so this runs as a plugin hook:
//
// - PreToolUse on Read, Grep and Glob: an agent may read the project and its own packet
//   of the open run, without a permission prompt, and nothing else. The first packet
//   that an agent reads is its packet, and it must be meant for its role.
// - SubagentStop, and PreToolUse on SubagentHandback (the tool that delivers the report
//   in auto mode): the reply of the agent is saved beside its packet, so that the main
//   thread does not have to copy it.
//
// Calls of the main thread and of other agents are not touched.

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { writeJson } from './files.mjs';
import { AGENT_PREFIX } from './ledger/record.mjs';
import { openRunOf } from './ledger/session.mjs';
import { isMain, sepHome } from './paths.mjs';
import { projectRoot } from './project-id.mjs';

const TOOLS = ['Read', 'Grep', 'Glob'];
const READ_JSON = (file) => JSON.parse(readFileSync(file, 'utf8'));

export const packetFile = (dir, name) => path.join(dir, 'packets', `${name}.md`);
export const replyFile = (dir, name) => path.join(dir, 'replies', `${name}.json`);
export const agentFile = (dir, agentId) => path.join(dir, 'agents', `${agentId}.json`);

// The real path, also of a file that does not exist (its nearest real folder).
function realPath(file) {
  const missing = [];
  for (let current = file; ; current = path.dirname(current)) {
    try {
      return path.join(realpathSync.native(current), ...missing);
    } catch {
      if (path.dirname(current) === current) return file;
      missing.unshift(path.basename(current));
    }
  }
}

const relativeInside = (folder, file) => {
  const relative = path.relative(folder, file);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative)) ? relative : null;
};
const isNetworkPath = (text) => /^[\\/]{2}/.test(text);

const decision = (permissionDecision, permissionDecisionReason) => ({
  hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision, permissionDecisionReason },
});
const deny = (reason) => decision('deny', `Security Engineering Pipeline: ${reason}`);

// The packet that the path names, if it is one of the open run.
function packetName(run, file) {
  const relative = run?.dir ? relativeInside(realPath(path.join(run.dir, 'packets')), file) : null;
  return relative && /^[a-z0-9-]+\.md$/.test(relative) ? relative.slice(0, -3) : null;
}

function bindPacket(run, name, role, agentId) {
  const packets = READ_JSON(path.join(run.dir, 'packets.json'));
  if (packets[name]?.agent !== role) return deny(`the packet ${name} is not for a ${role}.`);
  const file = agentFile(run.dir, agentId);
  if (existsSync(file)) {
    if (READ_JSON(file).packet !== name) return deny('an agent works on one packet only.');
  } else writeJson(file, { packet: name, agent: role, round: packets[name].round });
  return decision('allow', 'The packet of this agent.');
}

function checkRead(input, run) {
  const role = input.agent_type.slice(AGENT_PREFIX.length);
  const { file_path: filePath, path: searchPath, pattern } = input.tool_input ?? {};
  const asked = (input.tool_name === 'Read' ? filePath : searchPath) || (input.tool_name === 'Read' ? null : input.cwd);
  if (typeof asked !== 'string') return deny('the call names no path.');
  // A glob pattern can leave the folder that it is given.
  if (input.tool_name === 'Glob' && (path.isAbsolute(String(pattern)) || /^[a-z]:/i.test(String(pattern)) || String(pattern).split(/[\\/]/).includes('..'))) {
    return deny('use a pattern relative to the project, without "..".');
  }
  // Looking up a network path can already contact another computer.
  if (isNetworkPath(asked)) return deny('network paths are not part of the project.');
  const file = realPath(path.resolve(input.cwd, asked));
  if (isNetworkPath(file)) return deny('network paths are not part of the project.');
  const name = input.tool_name === 'Read' ? packetName(run, file) : null;
  if (name) return bindPacket(run, name, role, input.agent_id);
  const inProject = relativeInside(realPath(run?.root ?? projectRoot(input.cwd)), file);
  if (inProject === null) return deny('agents can read only the project and their own packet.');
  if (inProject.split(path.sep)[0].toLowerCase() === '.git') return deny('the .git folder is not part of the review.');
  // Outside a run the user's own permission settings decide.
  return run?.dir ? decision('allow', 'A file of the reviewed project.') : null;
}

function saveReply(input, run, text) {
  const bound = run?.dir && agentFile(run.dir, input.agent_id);
  if (!bound || !existsSync(bound) || !text?.trim()) return;
  const { packet, round } = READ_JSON(bound);
  writeJson(replyFile(run.dir, packet), { packet, round, agent_id: input.agent_id, text });
}

// Handles one event. Returns the hook output, or null to leave the call alone.
export function handle(input, { home = sepHome() } = {}) {
  if (!input.agent_type?.startsWith(AGENT_PREFIX) || !/^[\w-]+$/.test(input.agent_id ?? '')) return null;
  const run = openRunOf(home, input.session_id);
  if (input.hook_event_name === 'PreToolUse' && TOOLS.includes(input.tool_name)) return checkRead(input, run);
  if (input.hook_event_name === 'PreToolUse' && input.tool_name === 'SubagentHandback') {
    saveReply(input, run, input.tool_input?.message);
  } else if (input.hook_event_name === 'SubagentStop') {
    const file = run?.dir && agentFile(run.dir, input.agent_id);
    const bound = file && existsSync(file) ? READ_JSON(file) : null;
    // In auto mode the report went through SubagentHandback, and this is only a closing text.
    const saved = bound && existsSync(replyFile(run.dir, bound.packet)) ? READ_JSON(replyFile(run.dir, bound.packet)) : null;
    const text = input.last_assistant_message;
    if (saved?.agent_id !== input.agent_id || text?.includes('{')) saveReply(input, run, text);
    if (bound) writeJson(file, { ...bound, finished: true });
  }
  return null;
}

if (isMain(import.meta.url)) {
  let input;
  try {
    input = JSON.parse(readFileSync(0, 'utf8'));
    const output = handle(input);
    if (output) console.log(JSON.stringify(output));
  } catch (error) {
    // A check that fails must not let one of our agents read: exit 2 blocks the call.
    console.error(`security-engineering-pipeline access check: ${error.message}`);
    const ours = input === undefined || input.agent_type?.startsWith(AGENT_PREFIX);
    process.exitCode = ours && input?.hook_event_name === 'PreToolUse' ? 2 : 1;
  }
}
