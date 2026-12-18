// The usage log: one JSONL file per local day in <home>/ledger/.

import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

const pad = (n) => String(n).padStart(2, '0');

export function localDate(date) {
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

export function localTimestamp(date) {
  const offset = -date.getTimezoneOffset();
  const zone = `${offset < 0 ? '-' : '+'}${pad(Math.floor(Math.abs(offset) / 60))}:${pad(Math.abs(offset) % 60)}`;
  return `${localDate(date)}T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}${zone}`;
}

export function appendEntries(home, entries, now = new Date()) {
  if (entries.length === 0) return;
  const dir = path.join(home, 'ledger');
  mkdirSync(dir, { recursive: true });
  const ts = localTimestamp(now);
  const text = entries.map((entry) => `${JSON.stringify({ ts, ...entry })}\n`).join('');
  appendFileSync(path.join(dir, `${localDate(now)}.jsonl`), text);
}

// Reads the days from..to (inclusive, YYYY-MM-DD; both optional).
export function readEntries(home, { from = '', to = '9999' } = {}) {
  const dir = path.join(home, 'ledger');
  const entries = [];
  let badLines = 0;
  if (!existsSync(dir)) return { entries, badLines };
  for (const name of readdirSync(dir).sort()) {
    const day = /^(\d{4}-\d{2}-\d{2})\.jsonl$/.exec(name)?.[1];
    if (!day || day < from || day > to) continue;
    for (const line of readFileSync(path.join(dir, name), 'utf8').split('\n')) {
      if (line.trim() === '') continue;
      try {
        entries.push({ day, ...JSON.parse(line) });
      } catch {
        badLines += 1;
      }
    }
  }
  return { entries, badLines };
}
