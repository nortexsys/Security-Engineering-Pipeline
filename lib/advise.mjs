#!/usr/bin/env node
// Estimates an audit before it starts (DESIGN §6 and §9): agents, time and usage.
// It reads the project only, calls no model, and uses no network.
//
// Usage: node lib/advise.mjs [--only threat-model | --incremental] [--cwd <dir>] [--scope <path>]... [--exclude <path>]...
//
// The shares of findings and questions per unit come from
// https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/advise.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: rewritten. It counts the steps of our audit, gives a range, and takes the
// usage of each role from our usage log when there is enough of it.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { PER_CHECK, PER_HISTORY, currentMap, planIncremental, readThreatModel } from './audit.mjs';
import { isSetUp, locate } from './dossier/dossier.mjs';
import { loadFindings } from './findings.mjs';
import { checkBudget, loadBudget, spentOn } from './ledger/budget.mjs';
import { readEntries } from './ledger/ledger.mjs';
import { loadPricing, responseCost } from './ledger/pricing.mjs';
import { PLUGIN_ROOT, isMain, sepHome } from './paths.mjs';
import { ROLES, loadSettings } from './settings.mjs';
import { ITEMS_PER_PACKET, invariantItems } from './unit-review/cross-unit.mjs';
import { historyItems } from './unit-review/history.mjs';
import { makeUnits, readProject } from './unit-review/review-files.mjs';

const LEAD = 'security-lead';
// Low, expected, high. Expected is Cloudflare's measurement on 11 audits.
const FINDINGS_PER_UNIT = [0.2, 0.8, 1.6];
const ITEMS_PER_UNIT = [0, 2.4, 4];
const MINUTES_PER_AGENT = [2, 5, 8]; // they measured 4.2 at a lower effort
const SCAN_MINUTES = [1, 2, 10];
const RETRIES = 0.1; // only in the high figure

const SAMPLES = 3; // from here on, our own log replaces the assumptions
const SPREAD = { measured: [0.7, 1, 1.5], assumed: [0.4, 1, 2.5] };

// Tokens of one agent before there is data of our own: guesses, and the output says so.
// For the security-lead it is the share of the main thread for each agent it starts.
const ASSUMED = {
  cartographer: { input: 1000, output: 12000, cache_write: 80000, cache_read: 900000 },
  historian: { input: 1000, output: 12000, cache_write: 70000, cache_read: 700000 },
  planner: { input: 1000, output: 8000, cache_write: 60000, cache_read: 500000 },
  'unit-reviewer': { input: 1000, output: 20000, cache_write: 90000, cache_read: 900000 },
  'diff-reviewer': { input: 1000, output: 12000, cache_write: 60000, cache_read: 500000 },
  verifier: { input: 1000, output: 20000, cache_write: 90000, cache_read: 900000 },
  'chain-analyst': { input: 1000, output: 20000, cache_write: 100000, cache_read: 1200000 },
  reporter: { input: 1000, output: 3000, cache_write: 25000, cache_read: 50000 },
  [LEAD]: { input: 500, output: 1000, cache_write: 4000, cache_read: 250000 },
};
const TOKENS = ['input', 'output', 'cache_write', 'cache_read'];
// What each alias means now, only to find a price.
const PRICED_AS = { haiku: 'claude-haiku-5-5', sonnet: 'claude-sonnet-5-5', opus: 'claude-opus-5-5', fable: 'claude-fable-5-2' };
const LEAD_MODEL = 'opus'; // the session's own model is not known here

export function defaultModel(role) {
  return /^model: (\w+)$/m.exec(readFileSync(path.join(PLUGIN_ROOT, 'agents', `${role}.md`), 'utf8').replaceAll('\r', ''))[1];
}

const three = (make) => [0, 1, 2].map(make);
const add = (lists) => three((at) => lists.reduce((sum, list) => sum + list[at], 0));
const batches = (count, size) => Math.ceil(count / size);

// The agents of each step as [low, expected, high]. The steps run one after another.
export function countAgents({ units, map, history, scanner, invariants, only = null }) {
  if (only === 'threat-model') return [{ step: 'map', agents: { cartographer: [1, 1, 1] } }];
  const cross = three((at) => (at === 0 && units < 2 && invariants === 0 ? 0 : Math.max(1, batches(ITEMS_PER_UNIT[at] * units + invariants, ITEMS_PER_PACKET))));
  return [
    { step: 'map', agents: { cartographer: three(() => (map ? 0 : 1)), historian: three(() => batches(history, PER_HISTORY)) } },
    { step: 'plan', agents: { planner: [1, 1, 1] } },
    { step: 'review', agents: { 'unit-reviewer': three(() => units) } },
    { step: 'verify', agents: { verifier: three((at) => batches(FINDINGS_PER_UNIT[at] * units + scanner[at], PER_CHECK)) } },
    { step: 'cross', agents: { 'chain-analyst': cross } },
    { step: 'verify-cross', agents: { verifier: [0, 1, Math.max(1, cross[2])] } },
    { step: 'chains', agents: { 'chain-analyst': [0, 0, 1] } },
    { step: 'verify-chains', agents: { verifier: [0, 0, 1] } },
    { step: 'report', agents: { reporter: [1, 1, 1] } },
  ];
}

const mean = (list, key) => list.reduce((sum, entry) => sum + entry[key], 0) / list.length;

// What one agent of each role used in earlier runs: { role: { usd, input, ... } }.
export function measuredUsage(entries, models) {
  const own = entries.filter(({ run_id: run, usd_equiv: usd }) => run && Number.isFinite(usd));
  const measured = {};
  for (const role of ROLES) {
    const samples = own.filter(({ agent, model }) => agent === role && model.includes(models[role]));
    if (samples.length >= SAMPLES) measured[role] = Object.fromEntries(['usd_equiv', ...TOKENS].map((key) => [key, mean(samples, key)]));
  }
  const runs = [...new Set(own.map(({ run_id: run }) => run))].map((run) => own.filter((entry) => entry.run_id === run)).map((lines) => {
    const lead = lines.filter(({ agent }) => agent === LEAD);
    const started = lines.length - lead.length;
    if (lead.length === 0 || started === 0) return null;
    return Object.fromEntries(['usd_equiv', ...TOKENS].map((key) => [key, (mean(lead, key) * lead.length) / started]));
  }).filter(Boolean);
  if (runs.length >= SAMPLES) measured[LEAD] = Object.fromEntries(['usd_equiv', ...TOKENS].map((key) => [key, mean(runs, key)]));
  return measured;
}

// What the steps cost, with the usage log and the prices of the user.
export function forecast({ dossier, settings, steps, home, now = new Date(), scan = SCAN_MINUTES, retry = true }) {
  const models = Object.fromEntries(ROLES.map((role) => [role, settings.models[role] ?? defaultModel(role)]));
  models[LEAD] = LEAD_MODEL;
  const pricing = loadPricing(home);
  const measured = measuredUsage(readEntries(home).entries, models);
  const counts = {};
  for (const { agents } of steps) for (const [role, count] of Object.entries(agents)) counts[role] = add([counts[role] ?? [0, 0, 0], count]);
  const once = add(Object.values(counts));
  const retries = retry ? Math.ceil(once[2] * RETRIES) : 1;
  const total = [once[0], once[1], once[2] + retries];
  counts[LEAD] = total;

  const rows = Object.entries(counts).filter(([, count]) => count[2] > 0).map(([role, count]) => {
    const source = measured[role] ? 'measured' : 'assumed';
    const one = measured[role] ?? ASSUMED[role];
    const usd = measured[role]?.usd_equiv ?? responseCost(pricing, PRICED_AS[models[role]], {
      input: one.input, output: one.output, cache_write_5m: one.cache_write, cache_write_1h: 0, cache_read: one.cache_read,
    });
    if (usd === null) throw new Error(`pricing.json has no price for ${PRICED_AS[models[role]]}`);
    const tokens = TOKENS.reduce((sum, key) => sum + one[key], 0);
    const times = (value) => three((at) => count[at] * value * SPREAD[source][at]);
    return { role, model: role === LEAD ? 'this session' : models[role], count, source, usd: times(usd), tokens: times(tokens) };
  });
  const perAgent = rows.filter(({ role }) => role !== LEAD);
  const extra = (key) => (retries * perAgent.reduce((sum, row) => sum + row[key][2], 0)) / once[2];
  const sum = (key) => add([...rows.map((row) => row[key]), [0, 0, extra(key)]]);

  const rounds = three((at) => steps.reduce((all, { agents }) => all + batches(add(Object.values(agents))[at], settings.parallel), 0) + (at === 2 ? batches(retries, settings.parallel) : 0));
  const minutes = three((at) => rounds[at] * MINUTES_PER_AGENT[at] + scan[at]);
  const usd = sum('usd');
  return {
    project: dossier.id, parallel: settings.parallel, steps, rows, agents: total, minutes, usd, tokens: sum('tokens'),
    budget: checkBudget({ estimateUsd: usd[1], spentTodayUsd: spentOn(home, now), budget: loadBudget(dossier.root, home) }),
  };
}

export function estimate({ cwd = process.cwd(), home = sepHome(), scope = [], exclude = [], only = null, incremental = false, now = new Date() }) {
  if (only !== null && only !== 'threat-model') throw new Error('--only must be threat-model');
  const dossier = locate(cwd, home);
  if (!isSetUp(dossier)) throw new Error('this project has no dossier yet; run setup first');
  const settings = loadSettings(dossier, { scope, exclude });
  const { files, skipped, gaps } = readProject(dossier.root, settings);
  if (files.length === 0) throw new Error('there is no file to review in this scope');
  const all = makeUnits(files);
  const plan = incremental ? planIncremental(dossier, all, { scope, exclude }) : null;
  const units = plan?.stale ?? all;
  if (units.length === 0) throw new Error('no unit changed since the last audit: there is nothing to review');
  const own = new Set(units.flatMap((unit) => unit.files.map((file) => file.path)));
  const known = loadFindings(dossier).filter(({ file, status, origin }) => status === 'open' && origin.startsWith('deterministic:') && (!plan || own.has(file))).length;
  const history = only || incremental ? { items: [] } : historyItems(dossier.root);
  const steps = countAgents({
    only,
    units: units.length,
    map: currentMap(dossier, files) !== null,
    history: history.items.length,
    // The scanners run when the audit starts, so their number of findings is a guess the first time.
    scanner: known > 0 ? [known, known, known * 2] : [0, 0.2 * units.length, units.length + 10],
    invariants: only ? 0 : invariantItems(dossier.root).length,
  });

  return {
    ...forecast({ dossier, settings, steps, home, now, ...(only ? { scan: [0, 0, 0], retry: false } : {}) }),
    only,
    incremental,
    title: incremental ? 'the incremental audit' : undefined,
    subject: plan ? `${units.length} of ${all.length} unit(s) changed since the last audit${plan.rules_changed ? ' (the threat model changed, so all count)' : ''}: ${own.size} files.` : undefined,
    files: files.length,
    lines: files.reduce((total, file) => total + file.lines, 0),
    units: units.length,
    skipped: Object.fromEntries(Object.entries(skipped).map(([reason, list]) => [reason, list.length])),
    generated: skipped.generated ?? [],
    gaps,
    notes: settings.notes,
    history: history.items.length,
    threat_model: readThreatModel(dossier) !== null,
    deps_folder: path.join(dossier.privateDir, 'deps'),
  };
}

const whole = (value) => new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 }).format(value);
const money = (value) => `$${value.toFixed(2)}`;
const million = (value) => `${(value / 1e6).toFixed(value < 1e6 ? 2 : 1)}M`;
const clean = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, '?').replace(/[|<>`[\]]/g, '\\$&');
const range = ([low, , high], format) => (format(low) === format(high) ? format(low) : `${format(low)} to ${format(high)}`);

export function render(result) {
  const assumed = result.rows.filter(({ source }) => source === 'assumed').map(({ role }) => role);
  const out = [
    `# Estimate of ${result.title ?? (result.only ? 'the threat model draft' : 'the audit')}`,
    `Project: ${clean(result.project)}. ${result.subject ? clean(result.subject) : `${whole(result.files)} files (${whole(result.lines)} lines) in ${whole(result.units)} unit(s).`}`,
    [
      '| | Expected | Range |', '|---|--:|--:|',
      `| Agents | ${whole(result.agents[1])} | ${range(result.agents, whole)} |`,
      `| Time | ${whole(result.minutes[1])} min | ${range(result.minutes, whole)} min |`,
      `| Tokens, cache reads included | ${million(result.tokens[1])} | ${range(result.tokens, million)} |`,
      `| API-price equivalent | ${money(result.usd[1])} | ${range(result.usd, money)} |`,
    ].join('\n'),
    [
      '| Role | Model | Agents | USD equiv. | Based on |', '|---|---|--:|--:|---|',
      ...result.rows.map(({ role, model, count, usd, source }) => `| ${role} | ${model} | ${role === LEAD ? '(main thread)' : range(count, whole)} | ${money(usd[1])} | ${source === 'measured' ? 'your usage log' : 'assumption'} |`),
    ].join('\n'),
    `At most ${result.parallel} agent(s) work at the same time.`,
  ];
  if (assumed.length > 0) out.push(`The usage of ${assumed.length === result.rows.length ? 'every role' : assumed.join(', ')} is an assumption, not a measurement: take it as an order of magnitude. It is replaced when the usage log has ${SAMPLES} samples of a role.`);
  out.push('On a Claude subscription you do not pay the USD figure; the tokens count against your usage limits.');
  const { status, reasons, spentTodayUsd: spent } = result.budget;
  out.push(`Budget: ${status === 'ok' ? `within the limits (${money(spent)} used today)` : `${status.toUpperCase()}: ${reasons.join('; ')}`}.`);
  const facts = (result.facts ?? []).map(clean);
  if (!result.facts) facts.push(...auditFacts(result));
  if (facts.length > 0) out.push(['Good to know:', ...facts.map((fact) => `- ${fact}`)].join('\n'));
  if (result.deps_folder && !result.only) out.push(`Folder for the dependency check: ${result.deps_folder}`);
  return out.join('\n\n');
}

function auditFacts(result) {
  const facts = [];
  if (!result.only) facts.push(result.threat_model ? 'The threat model is used.' : 'There is no threat model: the agents cannot know what the owners accept or care about most.');
  if (!result.only && !result.incremental && result.history === 0) facts.push('No past security fix was found in the git history to learn from.');
  const other = Object.entries(result.skipped).filter(([reason]) => reason !== 'generated');
  if (other.length > 0) facts.push(`Not read by the reviewers: ${other.map(([reason, count]) => `${count} (${reason})`).join(', ')}.`);
  if (result.generated.length > 0) facts.push(`${result.generated.length} file(s) look generated or minified and are not read: ${result.generated.slice(0, 10).map(clean).join(', ')}.`);
  facts.push(...result.gaps, ...result.notes.map(clean));
  return facts;
}

if (isMain(import.meta.url)) {
  try {
    const { values } = parseArgs({
      options: { cwd: { type: 'string' }, only: { type: 'string' }, incremental: { type: 'boolean' }, scope: { type: 'string', multiple: true }, exclude: { type: 'string', multiple: true } },
    });
    console.log(render(estimate(values)));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
