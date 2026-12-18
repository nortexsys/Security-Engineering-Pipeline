// Reads model responses and their token usage from a Claude Code transcript (JSONL).

import { readFileSync } from 'node:fs';

const count = (value) => (Number.isFinite(value) && value > 0 ? value : 0);

function parseUsage(usage) {
  const total = count(usage.cache_creation_input_tokens);
  // Without a breakdown, treat cache writes as 5-minute ones.
  const oneHour = Math.min(count(usage.cache_creation?.ephemeral_1h_input_tokens), total);
  return {
    input: count(usage.input_tokens),
    output: count(usage.output_tokens),
    cache_write_5m: total - oneHour,
    cache_write_1h: oneHour,
    cache_read: count(usage.cache_read_input_tokens),
    fast: usage.speed === 'fast',
  };
}

// Returns { responses: Map<id, { id, ts, model, usage }>, texts: string[], badLines }.
// A response spans several lines (one per content block) that repeat the same id
// and usage, so each id counts once; its last line wins.
export function readTranscript(file, { includeSidechains = true } = {}) {
  const responses = new Map();
  const texts = [];
  let badLines = 0;
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    if (line.trim() === '') continue;
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      badLines += 1; // corrupt, or still being written
      continue;
    }
    const message = entry?.message;
    if (entry?.type !== 'assistant' || !message?.id || !message.usage) continue;
    if (entry.isSidechain && !includeSidechains) continue;
    if (message.model === '<synthetic>') continue; // local message, no model call
    for (const block of Array.isArray(message.content) ? message.content : []) {
      if (block?.type === 'text') texts.push(block.text);
    }
    responses.set(message.id, {
      id: message.id,
      ts: responses.get(message.id)?.ts ?? Date.parse(entry.timestamp),
      model: message.model ?? 'unknown',
      usage: parseUsage(message.usage),
    });
  }
  return { responses, texts, badLines };
}
