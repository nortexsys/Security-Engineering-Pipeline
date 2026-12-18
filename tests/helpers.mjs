// Shared builders for usage log tests.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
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
