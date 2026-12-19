// Reads the replies of the agents. A reply is a model's text about code that may be
// hostile: everything that is kept is checked and bounded, and a reply that does not
// hold what its role must return is an error, never "no findings".
//
// The contracts are adapted from https://github.com/cloudflare/security-audit-skill,
//   skills/security-audit/unit-review/{merge-units,cross-unit}.cjs
//   at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).

import { validateFindings } from '../validate/findings.mjs';
import jsonSchema from '../validate/json-schema.cjs';
import { COMPANION_FILES } from '../attack-classes.mjs';
import { SEVERITIES, brief, visible } from './packets.mjs';

export const VERDICTS = ['confirmed', 'primitive', 'unclear', 'refuted'];
const RESOLUTIONS = ['defect', 'no-defect', 'unresolved'];
const LIMITS = { list: 200, text: 1200, note: 6000, map: 400, model: 60000 };

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const filled = (value) => typeof value === 'string' && value.trim() !== '';
const line = (value) => (Number.isInteger(value) && value > 0 ? value : null);

// The one JSON object of a reply, alone, in a code fence or with text around it.
export function parseReply(text) {
  if (!filled(text)) throw new Error('the reply is empty');
  const start = text.indexOf('{');
  const end = text.lastIndexOf('}');
  const candidates = [text.trim(), /```(?:json)?\s*\n([\s\S]*?)\n\s*```/.exec(text)?.[1], start >= 0 && end > start ? text.slice(start, end + 1) : undefined];
  for (const candidate of candidates.filter(Boolean)) {
    let value;
    try {
      value = JSON.parse(candidate);
    } catch {
      continue;
    }
    if (!isObject(value)) continue;
    jsonSchema.enforceJsonTextLimits(candidate);
    return value;
  }
  throw new Error('the reply is not one JSON object (cut off, or with invalid JSON)');
}

// Entries that must hold some text fields. A malformed entry is dropped and counted.
function entries(value, required, optional = []) {
  const list = Array.isArray(value) ? value.slice(0, LIMITS.list) : [];
  return list.filter((entry) => isObject(entry) && required.every((key) => filled(entry[key]))).map((entry) => {
    const out = {};
    for (const key of [...required, ...optional]) if (filled(entry[key])) out[key] = brief(entry[key], LIMITS.text);
    if (line(entry.line)) out.line = entry.line;
    return out;
  });
}

const strings = (value, max) => (Array.isArray(value) ? value.filter(filled).slice(0, max).map((text) => brief(text, 400)) : []);

// Findings one by one, so that a wrong one does not take the others with it.
function findings(data, root, errors) {
  if (!Array.isArray(data.findings)) {
    errors.push('"findings" must be a list (empty when there is no defect)');
    return [];
  }
  return data.findings.flatMap((entry, index) => {
    if (!isObject(entry)) {
      errors.push(`findings[${index}]: must be an object`);
      return [];
    }
    const { sources, ...finding } = entry;
    const problems = validateFindings([finding], { repo: root });
    errors.push(...problems.map((message) => message.replace('$[0]', `findings[${index}]`)));
    return problems.length > 0 ? [] : [finding];
  });
}

const review = (data, { root }, errors) => ({
  findings: findings(data, root, errors),
  leads: entries(data.leads, ['file', 'question']),
  open: entries(data.open, ['claim', 'decides'], ['file', 'look']),
  notes: brief(data.notes, LIMITS.note),
});

function pass(data, { root, ids }, errors) {
  const value = { findings: findings(data, root, errors), groups: [], notes: brief(data.notes, LIMITS.note) };
  value.resolutions = entries(data.resolutions, ['id', 'verdict', 'reason'], ['claim', 'evidence', 'decides', 'finding'])
    .filter(({ id, verdict }) => RESOLUTIONS.includes(verdict) && (ids.includes(id) || /^C-\d{1,3}$/.test(id)));
  const answered = new Set(value.resolutions.map(({ id }) => id));
  const missing = ids.filter((id) => !answered.has(id));
  if (missing.length > 0) errors.push(`"resolutions" has no entry for ${missing.join(', ')}`);
  for (const group of Array.isArray(data.groups) ? data.groups.slice(0, LIMITS.list) : []) {
    if (!isObject(group) || !filled(group.root_cause) || !Array.isArray(group.ids)) continue;
    const members = [...new Set(group.ids.filter((id) => /^F-[0-9a-f]{10}(-\d{1,3})?$/.test(id)))];
    if (members.length > 1) value.groups.push({ ids: members, root_cause: brief(group.root_cause) });
  }
  return value;
}

const CONTRACTS = {
  cartographer(data, _context, errors) {
    if (!filled(data.summary)) errors.push('"summary" must be text');
    if (!Array.isArray(data.components) || data.components.length === 0) errors.push('"components" must be a list with at least one entry');
    if (!filled(data.threat_model)) errors.push('"threat_model" must be the draft as Markdown text');
    return {
      summary: brief(data.summary, LIMITS.note),
      components: entries(data.components, ['path', 'purpose'], ['security']),
      entry_points: entries(data.entry_points, ['name', 'file'], ['input', 'controls']),
      trust_boundaries: strings(data.trust_boundaries, LIMITS.map),
      threat_model: filled(data.threat_model) ? data.threat_model.slice(0, LIMITS.model).split(/\r?\n/).map(visible).join('\n') : '',
      notes: brief(data.notes, LIMITS.note),
    };
  },

  // The planner can add to the review of a unit. It cannot take a unit or a file away.
  planner(data, { ids }, errors) {
    if (!Array.isArray(data.units)) errors.push('"units" must be a list');
    const units = {};
    for (const entry of Array.isArray(data.units) ? data.units : []) {
      if (!isObject(entry) || !ids.includes(entry.id)) continue;
      units[entry.id] = {
        priority: [1, 2, 3].includes(entry.priority) ? entry.priority : 2,
        focus: strings(entry.focus, 8),
        catalogs: strings(entry.catalogs, 2).filter((name) => COMPANION_FILES.includes(name)),
      };
    }
    const missing = ids.filter((id) => !units[id]);
    if (missing.length > 0) errors.push(`"units" has no entry for ${missing.join(', ')}`);
    return { units, notes: brief(data.notes, LIMITS.note) };
  },

  'unit-reviewer': review,

  'diff-reviewer'(data, { root, ids }, errors) {
    const list = findings(data, root, errors);
    list.filter(({ change }) => change === undefined).forEach(({ title }) => errors.push(`${brief(title, 80)}: "change" must be introduced, reopened or exposed`));
    return {
      findings: list.filter(({ change }) => change !== undefined),
      known: strings(data.known, LIMITS.list).filter((id) => ids.includes(id)),
      not_reviewed: strings(data.not_reviewed, LIMITS.list),
      threat_model_updates: strings(data.threat_model_updates, 30),
      notes: brief(data.notes, LIMITS.note),
    };
  },

  historian: pass,
  'chain-analyst': pass,

  verifier(data, { ids }, errors) {
    const verdicts = {};
    if (!Array.isArray(data.verdicts)) errors.push('"verdicts" must be a list');
    for (const entry of Array.isArray(data.verdicts) ? data.verdicts : []) {
      if (!isObject(entry) || !ids.includes(entry.id)) continue;
      const at = `verdict for ${entry.id}`;
      const before = errors.length;
      if (!VERDICTS.includes(entry.verdict)) errors.push(`${at}: "verdict" must be one of ${VERDICTS.join(', ')}`);
      if (!SEVERITIES.includes(entry.severity)) errors.push(`${at}: "severity" must be one of ${SEVERITIES.join(', ')}`);
      if (!(typeof entry.score === 'number' && entry.score >= 0 && entry.score <= 10)) errors.push(`${at}: "score" must be a number from 0 to 10`);
      if (!filled(entry.reason)) errors.push(`${at}: "reason" must be text`);
      if (entry.verdict === 'primitive' && !(filled(entry.would_need) && filled(entry.would_give))) {
        errors.push(`${at}: a primitive needs "would_need" and "would_give"`);
      }
      if (errors.length > before) continue;
      verdicts[entry.id] = {
        verdict: entry.verdict,
        reason: brief(entry.reason),
        severity: entry.severity,
        score: entry.score,
        ...(filled(entry.evidence) ? { evidence: brief(entry.evidence) } : {}),
        ...(entry.verdict === 'primitive' ? { would_need: brief(entry.would_need), would_give: brief(entry.would_give) } : {}),
      };
    }
    const missing = ids.filter((id) => !verdicts[id]);
    if (missing.length > 0 && errors.length === 0) errors.push(`"verdicts" has no entry for ${missing.join(', ')}`);
    return { verdicts };
  },

  reporter(data, { ids }, errors) {
    if (!filled(data.summary)) errors.push('"summary" must be text');
    return {
      summary: brief(data.summary, LIMITS.note),
      priorities: entries(data.priorities, ['id', 'why']).filter(({ id }) => ids.includes(id)),
      learnings: strings(data.learnings, 20),
    };
  },
};

// Agents read with absolute paths and repeat them. The report names files from the root
// of the project, and does not say where the project is on this computer.
function relativePaths(value, root) {
  const parts = root.split(/[\\/]+/).map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const inside = new RegExp(`${parts.join('[\\\\/]+')}[\\\\/]+([^\\s:"'\`,;)]*)`, process.platform === 'win32' ? 'gi' : 'g');
  const walk = (item) => {
    if (typeof item === 'string') return item.replace(inside, (_, name) => name.replace(/\\+/g, '/'));
    if (Array.isArray(item)) return item.map(walk);
    return isObject(item) ? Object.fromEntries(Object.entries(item).map(([key, entry]) => [key, walk(entry)])) : item;
  };
  return walk(value);
}

// Returns { value, errors }. value holds what is usable even when there are errors.
export function readReply(role, text, context = {}) {
  const errors = [];
  let data;
  try {
    data = parseReply(text);
    if (context.root) data = relativePaths(data, context.root);
  } catch (error) {
    return { value: null, errors: [error.message] };
  }
  const value = CONTRACTS[role](data, { ids: [], ...context }, errors);
  return { value, errors };
}

// When two findings are one defect: the same file, and near lines with the same class,
// the same words in the title, or near lines with most words in common.
const STOP_WORDS = new Set('a an and are as at be by can for from in into is it its no not of on or that the this to via when with without'.split(' '));
const titleWords = (title) => title.toLowerCase().split(/[^a-z0-9]+/).filter((word) => word && !STOP_WORDS.has(word));

export function sameDefect(a, b) {
  if (a.file !== b.file) return false;
  const apart = Math.abs(a.line - b.line);
  // Categories are free text, so an equal weakness number counts as the same class.
  const sameClass = a.category === b.category || (a.cwe === b.cwe && a.cwe !== 'CWE-unknown');
  // A scanner reports every vulnerability of a package at one line of the lockfile.
  if (a.category === 'vulnerable-dependency' && b.category === a.category) return a.title === b.title;
  if (apart <= 3 && sameClass) return true;
  const [first, second] = [titleWords(a.title), titleWords(b.title)];
  if (first.length > 0 && first.join(' ') === second.join(' ')) return true;
  if (first.length === 0 || second.length === 0 || !(apart <= 3 || (sameClass && apart <= 15))) return false;
  const words = new Set(second);
  const shared = new Set(first.filter((word) => words.has(word))).size;
  return shared / Math.min(new Set(first).size, words.size) >= 0.7;
}

// Keeps one finding for each defect. list: [{ finding, origin }], the preferred first;
// the one that stays gets the higher severity.
export function joinFindings(list) {
  const kept = [];
  for (const { finding, origin } of list) {
    const twin = kept.find((item) => sameDefect(item.finding, finding));
    if (!twin) {
      kept.push({ finding: { ...finding }, origin });
      continue;
    }
    if (SEVERITIES.indexOf(finding.severity) < SEVERITIES.indexOf(twin.finding.severity)) twin.finding.severity = finding.severity;
    twin.finding.previous ??= finding.previous;
    if (twin.finding.previous === undefined) delete twin.finding.previous;
  }
  return kept;
}
