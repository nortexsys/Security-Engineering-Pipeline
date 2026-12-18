#!/usr/bin/env node
// Compares an estimate with the project's budget and with today's usage (DESIGN §6).
//
// Usage: node lib/ledger/budget.mjs --estimate <usd> [--cwd <dir>]
// Prints JSON. "warn" means stop and ask the user; "block" means do not start.

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { locate, readShared } from '../dossier/dossier.mjs';
import { isMain, sepHome } from '../paths.mjs';
import { localDate, readEntries } from './ledger.mjs';

export const DEFAULT_BUDGET = { per_run_usd: 25, daily_usd: 40, mode: 'warn' };

const MODES = ['off', 'warn', 'block']; // from loosest to strictest

function withDefaults(config, defaults, file) {
  const budget = { ...defaults, ...config?.budget };
  for (const key of ['per_run_usd', 'daily_usd']) {
    if (!(Number.isFinite(budget[key]) && budget[key] >= 0)) throw new Error(`${file}: budget.${key} must be a number >= 0`);
  }
  if (!MODES.includes(budget.mode)) throw new Error(`${file}: budget.mode must be warn, block or off`);
  return budget;
}

// The user's own config.json sets the ceiling. The reviewed repository is not
// trusted, so its config can only lower the limits or make the mode stricter.
export function loadBudget(projectDir, home = sepHome()) {
  const file = path.join(home, 'config.json');
  const user = withDefaults(existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null, DEFAULT_BUDGET, file);
  const project = withDefaults(readShared(locate(projectDir, home), 'config.json'), user, "the project's config.json");
  return {
    per_run_usd: Math.min(user.per_run_usd, project.per_run_usd),
    daily_usd: Math.min(user.daily_usd, project.daily_usd),
    mode: MODES[Math.max(MODES.indexOf(user.mode), MODES.indexOf(project.mode))],
  };
}

export function spentOn(home, date = new Date()) {
  const day = localDate(date);
  return readEntries(home, { from: day, to: day }).entries.reduce((sum, entry) => sum + (entry.usd_equiv ?? 0), 0);
}

export function checkBudget({ estimateUsd, spentTodayUsd, budget = DEFAULT_BUDGET }) {
  if (!(Number.isFinite(estimateUsd) && estimateUsd >= 0)) throw new Error('the estimate must be a number >= 0');
  const reasons = [];
  if (budget.mode !== 'off') {
    const total = spentTodayUsd + estimateUsd;
    if (estimateUsd > budget.per_run_usd) {
      reasons.push(`estimate $${estimateUsd.toFixed(2)} is over the per-run budget of $${budget.per_run_usd.toFixed(2)}`);
    }
    if (total > budget.daily_usd) {
      reasons.push(`today would reach $${total.toFixed(2)}, over the daily budget of $${budget.daily_usd.toFixed(2)}`);
    }
  }
  return { status: reasons.length === 0 ? 'ok' : budget.mode, reasons, estimateUsd, spentTodayUsd, budget };
}

if (isMain(import.meta.url)) {
  try {
    const { values } = parseArgs({ options: { estimate: { type: 'string' }, cwd: { type: 'string' } } });
    const result = checkBudget({
      estimateUsd: values.estimate?.trim() ? Number(values.estimate) : NaN,
      spentTodayUsd: spentOn(sepHome()),
      budget: loadBudget(path.resolve(values.cwd ?? '.')),
    });
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
