// Shared builders for tests.

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

export function tempDir(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'sep-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5 }));
  return dir;
}

// One transcript line as Claude Code writes it.
export function assistant(id, { ts = 0, model = 'claude-sonnet-5-5', text, sidechain = false, speed = 'standard', ...usage } = {}) {
  return {
    type: 'assistant',
    isSidechain: sidechain,
    timestamp: new Date(ts).toISOString(),
    message: {
      id,
      model,
      content: text === undefined ? [{ type: 'tool_use', id: 'x', name: 'Read', input: {} }] : [{ type: 'text', text }],
      usage: {
        input_tokens: usage.input ?? 0,
        output_tokens: usage.output ?? 0,
        cache_creation_input_tokens: (usage.write5m ?? 0) + (usage.write1h ?? 0),
        cache_creation: { ephemeral_5m_input_tokens: usage.write5m ?? 0, ephemeral_1h_input_tokens: usage.write1h ?? 0 },
        cache_read_input_tokens: usage.read ?? 0,
        speed,
      },
    },
  };
}

// Objects become JSON lines; strings are written as they are.
export function writeTranscript(file, lines) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, lines.map((line) => `${typeof line === 'string' ? line : JSON.stringify(line)}\n`).join(''));
  return file;
}

// A valid finding as an agent returns it.
export function finding(values = {}) {
  return {
    title: 'Missing ownership check',
    category: 'access-control',
    cwe: 'CWE-639',
    severity: 'high',
    confidence: 'high',
    file: 'src/app.js',
    line: 2,
    attacker: 'Any signed-in user.',
    path: [
      { kind: 'entrypoint', file: 'src/app.js', line: 1, description: 'The id comes from the request.' },
      { kind: 'sink', file: 'src/app.js', line: 2, description: 'The record is read without a check.' },
    ],
    missing_control: 'A check that the record belongs to the user.',
    impact: 'Reads the records of other users.',
    fix: 'Compare the owner of the record with the user.',
    ...values,
  };
}

// A git repository with a remote and the given files.
export function repository(dir, files = { 'src/app.js': 'one\ntwo\nthree\n' }, remote = 'https://example.com/team/app.git') {
  mkdirSync(dir, { recursive: true });
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
  execFileSync('git', ['init', '--quiet', dir]);
  execFileSync('git', ['-C', dir, 'remote', 'add', 'origin', remote]);
  return dir;
}

// Creates a link, or skips the test where the system does not allow it.
export function link(t, target, file, type) {
  try {
    symlinkSync(target, file, type);
    return true;
  } catch (error) {
    if (error.code !== 'EPERM') throw error;
    t.skip('this system does not allow symbolic links');
    return false;
  }
}
