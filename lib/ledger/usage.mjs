#!/usr/bin/env node
// Reports the usage log.
//
// Usage: node lib/ledger/usage.mjs                 tables for today, 7 days and this month
//        node lib/ledger/usage.mjs --export csv    writes the whole log to a CSV file

import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { isMain, sepHome } from '../paths.mjs';
import { localDate, localTimestamp, readEntries } from './ledger.mjs';

const COLUMNS = [
  'ts', 'run_id', 'project', 'command', 'agent', 'model', 'responses',
  'input', 'output', 'cache_write', 'cache_write_1h', 'cache_read', 'usd_equiv',
];
const SUMS = ['input', 'output', 'cache_write', 'cache_read'];
const number = new Intl.NumberFormat('en-US');
const unpriced = (entry) => !Number.isFinite(entry.usd_equiv);

function row(label, entries) {
  const sum = (key) => entries.reduce((acc, entry) => acc + (entry[key] ?? 0), 0);
  const usd = sum('usd_equiv');
  const cells = [label, ...SUMS.map((key) => number.format(sum(key))), `$${usd.toFixed(2)}${entries.some(unpriced) ? ' *' : ''}`];
  return { usd, text: `| ${cells.join(' | ')} |` };
}

function table(title, groups) {
  const rows = [...groups].map(([name, entries]) => row(name, entries)).sort((a, b) => b.usd - a.usd);
  return [
    `| ${title} | Input | Output | Cache write | Cache read | USD equiv. |`,
    '|---|--:|--:|--:|--:|--:|',
    ...rows.map(({ text }) => text),
  ].join('\n');
}

function groupBy(entries, key) {
  const groups = new Map();
  for (const entry of entries) {
    const name = String(entry[key] ?? '(none)').replace(/[|\r\n]/g, ' ');
    if (!groups.has(name)) groups.set(name, []);
    groups.get(name).push(entry);
  }
  return groups;
}

export function report(home, now = new Date()) {
  const today = localDate(now);
  const week = localDate(new Date(now.getFullYear(), now.getMonth(), now.getDate() - 6));
  const month = `${today.slice(0, 7)}-01`;
  const { entries, badLines } = readEntries(home, { from: week < month ? week : month, to: today });
  const out = ['# Usage log'];
  for (const [title, from] of [['Today', today], ['Last 7 days', week], ['This month', month]]) {
    const period = entries.filter(({ day }) => day >= from);
    out.push(`## ${title} (${from === today ? today : `${from} to ${today}`})`);
    if (period.length === 0) {
      out.push('No usage logged.');
      continue;
    }
    for (const [name, key] of [['Project', 'project'], ['Command', 'command'], ['Agent', 'agent']]) {
      out.push(table(name, groupBy(period, key)));
    }
    out.push(table('Total', [['All', period]]));
  }
  out.push('USD is the API-price equivalent. On a Claude subscription you do not pay it; the tokens count against your usage limits.');
  const models = [...new Set(entries.filter(unpriced).map(({ model }) => model))];
  if (models.length > 0) {
    out.push(`\\* Some usage has no price and is left out of the USD figure: ${models.join(', ')}. Add the model to ${path.join(home, 'pricing.json')}.`);
  }
  if (badLines > 0) out.push(`Skipped ${badLines} unreadable log line(s).`);
  return out.join('\n\n');
}

const cell = (value) => {
  const text = String(value ?? '');
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
};

export function exportCsv(home, now = new Date()) {
  const { entries } = readEntries(home);
  const rows = [COLUMNS, ...entries.map((entry) => COLUMNS.map((name) => entry[name]))];
  const stamp = localTimestamp(now).slice(0, 19).replace(/:/g, '').replace('T', '-');
  const file = path.join(home, 'exports', `usage-${stamp}.csv`);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `${rows.map((values) => values.map(cell).join(',')).join('\n')}\n`);
  return { file, count: entries.length };
}

if (isMain(import.meta.url)) {
  try {
    const { values } = parseArgs({ options: { export: { type: 'string' } } });
    if (values.export === undefined) {
      console.log(report(sepHome()));
    } else if (values.export === 'csv') {
      const { file, count } = exportCsv(sepHome());
      console.log(`Exported ${count} log line(s) to ${file}`);
    } else {
      throw new Error('only --export csv is supported');
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
