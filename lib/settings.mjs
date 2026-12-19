// The settings of a review. The user's own config.json wins over the one of the
// reviewed project, which is not trusted: what it sets is shown before a run starts.

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { readShared } from './dossier/dossier.mjs';

export const ROLES = ['cartographer', 'historian', 'planner', 'unit-reviewer', 'diff-reviewer', 'verifier', 'chain-analyst', 'reporter'];
const MODELS = ['haiku', 'sonnet', 'opus', 'fable'];
const MAX_PARALLEL = 10;
const DEFAULT_PARALLEL = 5;
const FAIL_ON = ['never', 'critical', 'high', 'medium', 'low']; // from loosest to strictest

const list = (value, name) => {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || item === '' || item.length > 300)) throw new Error(`${name} must be a list of paths`);
  return value;
};

const failOn = (config, fallback, source) => {
  const value = config.gate?.fail_on ?? fallback;
  if (!FAIL_ON.includes(value)) throw new Error(`${source}: gate.fail_on must be one of ${FAIL_ON.join(', ')}`);
  return value;
};

// Returns { parallel, models, scope, exclude, failOn, notes }. shared: the content of the
// project's config.json, when the one of the working tree is not to be trusted.
export function loadSettings(dossier, { scope = [], exclude = [], shared = readShared(dossier, 'config.json') } = {}) {
  const file = path.join(dossier.home, 'config.json');
  const user = (existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null) ?? {};
  const project = shared ?? {};
  const notes = [];
  const models = {};
  for (const [source, config] of [["the project's config.json", project], [file, user]]) {
    for (const [role, model] of Object.entries(config.models ?? {})) {
      if (!ROLES.includes(role)) throw new Error(`${source}: models has no role ${JSON.stringify(role)}`);
      if (!MODELS.includes(model)) throw new Error(`${source}: models.${role} must be one of ${MODELS.join(', ')}`);
      models[role] = model;
    }
  }
  for (const [role, model] of Object.entries(project.models ?? {})) {
    if (models[role] === model && user.models?.[role] === undefined) notes.push(`The project's config.json sets the model of ${role} to ${model}.`);
  }
  const parallel = user.parallel ?? project.parallel ?? DEFAULT_PARALLEL;
  if (!Number.isInteger(parallel) || parallel < 1 || parallel > MAX_PARALLEL) throw new Error(`parallel must be a whole number from 1 to ${MAX_PARALLEL}`);
  const own = list(project.exclude, "exclude in the project's config.json");
  if (own.length > 0) notes.push(`The project's config.json leaves these out of the audit: ${own.join(', ')}.`);
  const within = list(project.scope, "scope in the project's config.json");
  if (scope.length === 0 && within.length > 0) notes.push(`The project's config.json limits the audit to: ${within.join(', ')}.`);
  // The project can only make the gate stricter.
  const limit = failOn(user, 'high', file);
  const strictest = FAIL_ON[Math.max(FAIL_ON.indexOf(limit), FAIL_ON.indexOf(failOn(project, limit, "the project's config.json")))];
  return { parallel, models, failOn: strictest, scope: scope.length > 0 ? scope : within, exclude: [...new Set([...own, ...exclude])], notes };
}
