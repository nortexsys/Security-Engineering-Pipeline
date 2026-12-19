#!/usr/bin/env node
// Drives a full audit (DESIGN §9). The script keeps the state and writes the packets;
// the main thread only starts the agents that `next` names.
//
// Usage: node lib/audit.mjs start --session <id> [--scope <path>]... [--exclude <path>]... [--deps <deps.json>]
//        node lib/audit.mjs start --incremental --session <id>    only the units that changed since the baseline
//        node lib/audit.mjs start --only threat-model --session <id>    one agent drafts the threat model
//        node lib/audit.mjs next --session <id> [--failed <packet>]...
//        node lib/audit.mjs stop --session <id>
// start and next print JSON: { status: "start" | "wait" | "done", agents: [...], ... }.
//
// The order of the steps and the rule that a missing reply is a gap, never "no findings",
// follow skills/security-audit/UNIT-REVIEW.md of https://github.com/cloudflare/security-audit-skill
//   at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).

import { appendFileSync, existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { packetFile, replyFile } from './access.mjs';
import { COMPANION_FILES } from './attack-classes.mjs';
import { buildBaseline, contentHash, loadBaseline, saveBaseline, staleUnits, threatModelHash } from './baseline.mjs';
import { historySecrets } from './deterministic/history-secrets.mjs';
import { scan } from './deterministic/scan.mjs';
import { reviewStages } from './diff-review/stages.mjs';
import { isSetUp, locate, threatModelPath } from './dossier/dossier.mjs';
import { withLock, writeAtomic, writeJson } from './files.mjs';
import { loadFindings, recordFindings, setVerifications } from './findings.mjs';
import { AGENT_PREFIX } from './ledger/record.mjs';
import { openRunOf } from './ledger/session.mjs';
import { PLUGIN_ROOT, isMain, sepHome } from './paths.mjs';
import { ownsHistory } from './project-id.mjs';
import { closeRun, openRun } from './run-context.mjs';
import safeGit from './safe/safe-git.cjs';
import { loadSettings } from './settings.mjs';
import { advisoryItems, chunk, crossItems, invariantItems } from './unit-review/cross-unit.mjs';
import { classify, writeReport } from './unit-review/final-report.mjs';
import { historyItems } from './unit-review/history.mjs';
import { BUDGET, fileMap, packet, records, threatModelSection, unitPacket, visible } from './unit-review/packets.mjs';
import { joinFindings, readReply, sameDefect } from './unit-review/replies.mjs';
import { makeUnits, readProject } from './unit-review/review-files.mjs';

const ATTEMPTS = 2;
const STARTING_MS = 3 * 60 * 1000; // an agent that has not read its packet after this did not start
export const PER_CHECK = 10; // findings in one packet of the verifier
export const PER_HISTORY = 5;
const STALE_MAP = 0.2; // share of new or changed files that makes the map stale
const LEARNINGS = 30;
const DECIDED = ['accepted', 'false_positive'];

const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'));
export const stateFile = (dir) => path.join(dir, 'audit.json');
export const knowledge = (dossier, name) => path.join(dossier.privateDir, 'knowledge', name);
const byPlace = (a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line);

export function commitOf(root) {
  if (!ownsHistory(root)) return null;
  try {
    return safeGit.gitTarget(root, ['rev-parse', '--verify', 'HEAD']).toString().trim() || null;
  } catch (error) {
    safeGit.rethrowRefused(error);
    return null; // no commit yet
  }
}

// The stored map of the project, unless too many files changed since it was made.
export function currentMap(dossier, files) {
  const file = knowledge(dossier, 'map.json');
  if (!existsSync(file)) return null;
  const stored = readJson(file);
  const changed = files.filter(({ path: name, blob }) => stored.files[name] !== blob).length;
  return changed > files.length * STALE_MAP ? null : stored.map;
}

export function saveMap(dossier, files, commit, { threat_model: draft, ...map }) {
  writeJson(knowledge(dossier, 'map.json'), { version: 1, commit, files: Object.fromEntries(files.map((file) => [file.path, file.blob])), map });
  if (draft) writeAtomic(knowledge(dossier, 'threat-model-draft.md'), `${draft.trim()}\n`);
}

export function readThreatModel(dossier) {
  const file = threatModelPath(dossier);
  return existsSync(file) ? readFileSync(file, 'utf8') : null;
}

function learnings(dossier) {
  const file = knowledge(dossier, 'learnings.jsonl');
  if (!existsSync(file)) return [];
  return readFileSync(file, 'utf8').split('\n').filter(Boolean).slice(-LEARNINGS).map((line) => JSON.parse(line).lesson);
}

export function cartographerPacket({ units, threatModel }) {
  return packet({ title: 'Map of the project', data: ['## Files', '', ...fileMap(units), '', ...threatModelSection(threatModel, [])] });
}

const PASS_RULES = ['CANDIDATE_RULES', 'THREAT_MODEL_USE', 'SEVERITY', 'CONFIDENCE', 'FINDING_FORMAT'];
const PASS_BUDGET = `Your budget is about ${BUDGET * 3} tool calls. Spend it first on what can decide a serious defect.`;

// One audit: its state on disk and what every step needs.
class Audit {
  constructor(dossier, dir) {
    this.dossier = dossier;
    this.dir = dir;
    this.state = readJson(stateFile(dir));
    this.threatModel = this.state.threat_model === undefined ? readThreatModel(dossier) : this.state.threat_model;
  }

  save() {
    writeJson(stateFile(this.dir), this.state);
    // What the access hook needs to know.
    writeJson(path.join(this.dir, 'packets.json'), Object.fromEntries(Object.entries(this.state.packets).map(([name, { agent, round }]) => [name, { agent, round }])));
  }

  gap(text) {
    if (!this.state.gaps.includes(text)) this.state.gaps.push(text);
  }

  add(agent, name, text, context = {}) {
    writeAtomic(packetFile(this.dir, name), text);
    this.state.packets[name] = { agent, stage: this.state.stage, round: 1, context, listed: 0, done: false };
  }

  result(name) {
    const file = path.join(this.dir, 'results', `${name}.json`);
    return existsSync(file) ? readJson(file) : null;
  }

  // The usable results of one role: [{ name, context, value }].
  results(agent, stage = null) {
    return Object.entries(this.state.packets)
      .filter(([, entry]) => entry.agent === agent && (stage === null || entry.stage === stage))
      .map(([name, { context }]) => ({ name, context, value: this.result(name) }))
      .filter(({ value }) => value !== null);
  }

  // The findings of this audit as the register holds them.
  findings() {
    const ids = new Map(this.state.findings.map(({ id, isNew }) => [id, isNew]));
    return loadFindings(this.dossier).filter(({ id }) => ids.has(id)).map((finding) => ({ ...finding, isNew: ids.get(finding.id) }));
  }

  // Stores what the audit does not have yet. A chain is made of findings that are
  // already there, so its place does not make it a repetition.
  record(list) {
    const present = this.findings();
    const open = loadFindings(this.dossier).filter(({ status }) => status === 'open');
    const fresh = joinFindings(list).filter(({ finding }) => finding.chain || !present.some((known) => sameDefect(known, finding)));
    for (const { finding } of fresh) {
      if (finding.previous || finding.chain) continue;
      const known = open.find((item) => sameDefect(item, finding));
      if (known) finding.previous = known.id;
    }
    for (const origin of new Set(fresh.map((item) => item.origin))) {
      const stored = recordFindings(this.dossier, fresh.filter((item) => item.origin === origin).map(({ finding }) => finding), { origin, accepted: this.state.accepted });
      for (const { id, isNew } of stored) {
        if (!this.state.findings.some((item) => item.id === id)) this.state.findings.push({ id, isNew });
      }
    }
  }

  // The units under review, with the text of their files as it is now.
  units() {
    const own = new Set(this.state.units.map(({ id }) => id));
    return this.allUnits().filter(({ id }) => own.has(id));
  }

  // Also those that an incremental audit does not review again.
  allUnits() {
    if (this.read) return this.read;
    const files = new Map(readProject(this.dossier.root, this.state).files.map((file) => [file.path, file]));
    this.read = [...this.state.units, ...(this.state.current ?? [])].sort((a, b) => (a.id < b.id ? -1 : 1))
      .map((unit) => ({ id: unit.id, files: unit.files.map((file) => files.get(file.path)).filter(Boolean) }))
      .filter((unit) => unit.files.length > 0);
    return this.read;
  }

  // A scanner repeats what it finds. In an incremental audit, a result that has its verdict
  // is carried over unless its file is under review.
  settled(finding) {
    if (!this.state.current || this.state.units.some((unit) => unit.files.some((file) => file.path === finding.file))) return false;
    const known = loadFindings(this.dossier).find((item) => item.verification && item.status !== 'fixed' && sameDefect(item, finding));
    if (known && !this.state.before.includes(known.id)) this.state.before.push(known.id); // found by a change review
    return known !== undefined;
  }

  // The map section of a packet.
  map() {
    const file = knowledge(this.dossier, 'map.json');
    return existsSync(file) ? readJson(file).map : null;
  }

  mapSection() {
    const map = this.map();
    return map ? ['## Map of the project', '', ...records([{ id: 'map', ...map }]), ''] : [];
  }
}

// A change review checks only some findings, with the change at hand.
function openVerify(audit, { wanted = () => true, severity = 'SEVERITY', extra = [], data = [] } = {}) {
  const checked = new Set(audit.state.verified);
  const waiting = audit.findings().filter((finding) => !checked.has(finding.id) && !DECIDED.includes(finding.status) && wanted(finding)).sort(byPlace);
  for (let at = 0; at < waiting.length; at += PER_CHECK) {
    const batch = waiting.slice(at, at + PER_CHECK);
    const number = Object.values(audit.state.packets).filter(({ agent }) => agent === 'verifier').length + 1;
    audit.add('verifier', `check-${String(number).padStart(3, '0')}`, packet({
      title: 'Findings to check',
      rules: [severity],
      extra,
      data: [
        ...threatModelSection(audit.threatModel, batch.map(({ file }) => file)),
        '## Findings', '',
        ...records(batch.map((finding) => ({
          id: finding.id, title: finding.title, category: finding.category, cwe: finding.cwe, severity: finding.severity, confidence: finding.confidence,
          place: `${finding.file}:${finding.line}`, attacker: finding.attacker,
          path: finding.path.map((step) => `${step.kind} ${step.file}:${step.line} ${step.description}`),
          missing_control: finding.missing_control, impact: finding.impact, fix: finding.fix, threat_model_conflict: finding.threat_model_conflict,
          chain: finding.chain, change: finding.change, reported_by: finding.origin,
        }))), '',
        ...data,
      ],
    }), { ids: batch.map(({ id }) => id) });
  }
}

function closeVerify(audit) {
  const verdicts = Object.assign({}, ...audit.results('verifier', audit.state.stage).map(({ value }) => value.verdicts));
  setVerifications(audit.dossier, verdicts);
  audit.state.verified.push(...Object.keys(verdicts));
}

const STAGES = [
  {
    name: 'map',
    open(audit) {
      const units = audit.allUnits();
      if (!currentMap(audit.dossier, units.flatMap((unit) => unit.files))) {
        audit.add('cartographer', 'map', cartographerPacket({ units, threatModel: audit.threatModel }));
      }
      // The audit that made the baseline looked at the past fixes.
      if (audit.state.current) return;
      const { items, reason } = historyItems(audit.dossier.root);
      if (reason) audit.state.notes.push(`Past security fixes were not reviewed: ${reason}.`);
      for (let at = 0; at < items.length; at += PER_HISTORY) {
        const batch = items.slice(at, at + PER_HISTORY);
        audit.add('historian', `history-${at / PER_HISTORY + 1}`, packet({
          title: 'Past security fixes',
          rules: PASS_RULES,
          extra: [PASS_BUDGET],
          data: [...threatModelSection(audit.threatModel, []), '## Past fixes', '', ...records(batch), '', '## Files of the audit', '', ...fileMap(units)],
        }), { ids: batch.map(({ id }) => id) });
      }
    },
    close(audit) {
      const [made] = audit.results('cartographer');
      if (made) saveMap(audit.dossier, audit.allUnits().flatMap((unit) => unit.files), audit.state.commit, made.value);
    },
  },
  {
    name: 'plan',
    open(audit) {
      const units = audit.units();
      const known = loadFindings(audit.dossier).filter(({ status }) => status === 'open');
      const lessons = learnings(audit.dossier);
      audit.add('planner', 'plan', packet({
        title: 'Plan of the review',
        data: [
          '## Units', '',
          ...records(units.map((unit) => ({
            id: unit.id,
            files: unit.files.map((file) => `${file.path} (${file.lines} lines)`),
            known_findings: known.filter(({ file }) => unit.files.some((item) => item.path === file)).map(({ id, title }) => `${id} ${title}`),
          }))), '',
          '## Catalogs', '', ...COMPANION_FILES.map((name) => `- ${name}`), '',
          ...threatModelSection(audit.threatModel, units.flatMap((unit) => unit.files.map((file) => file.path))),
          ...audit.mapSection(),
          ...(lessons.length > 0 ? ['## Learnings of earlier audits', '', ...lessons.map((lesson) => `- ${visible(lesson)}`)] : []),
        ],
      }), { ids: units.map(({ id }) => id) });
    },
    close() {},
  },
  {
    name: 'review',
    open(audit) {
      const plan = audit.results('planner')[0]?.value.units ?? {};
      const known = loadFindings(audit.dossier);
      const units = audit.units();
      const all = audit.allUnits();
      const priority = ({ id }) => plan[id]?.priority ?? 2;
      for (const unit of [...units].sort((a, b) => priority(a) - priority(b))) {
        const { text, companions, frameworks } = unitPacket({
          unit, units: all, commit: audit.state.commit, threatModel: audit.threatModel, known, map: audit.map(), plan: plan[unit.id],
        });
        audit.add('unit-reviewer', unit.id, text, { catalogs: companions.map(({ file }) => file), frameworks: frameworks.map(({ framework }) => framework) });
        // The reviewer gets the content of now, so that is what the baseline records.
        audit.state.units.find(({ id }) => id === unit.id).files = unit.files.map(({ path: name, blob, lines }) => ({ path: name, blob, lines }));
      }
    },
    close(audit) {
      const agents = (role) => audit.results(role).flatMap(({ value }) => value.findings.map((finding) => ({ finding, origin: `agent:${role}` })));
      const scanners = Object.entries(audit.state.scan.findings)
        .flatMap(([tool, findings]) => findings.filter((finding) => !audit.settled(finding)).map((finding) => ({ finding, origin: `deterministic:${tool}` })));
      // An agent's finding says who attacks and how, so it stays when a scanner reports the same.
      audit.record([...agents('unit-reviewer'), ...agents('historian'), ...scanners]);
    },
  },
  { name: 'verify', open: openVerify, close: closeVerify },
  {
    name: 'cross',
    open(audit) {
      const findings = audit.findings();
      const units = audit.allUnits();
      const reviews = audit.results('unit-reviewer').map(({ name, value }) => ({ unit: name, value }));
      const deps = audit.state.deps ? readJson(audit.state.deps) : null;
      const items = [...crossItems({ reviews, findings }), ...advisoryItems(deps, findings), ...invariantItems(audit.dossier.root)];
      // With one unit and no question there is nothing across units to look at.
      const groups = items.length > 0 ? chunk(items) : units.length > 1 ? [[]] : [];
      const index = findings.map((finding) => `- ${finding.id} ${visible(finding.file)}:${finding.line} [${finding.verification?.severity ?? finding.severity}, ${finding.verification?.verdict ?? 'not verified'}] ${visible(finding.title)}`);
      groups.forEach((group, at) => audit.add('chain-analyst', `cross-${at + 1}`, packet({
        title: 'Cross-unit pass',
        rules: PASS_RULES,
        extra: [PASS_BUDGET],
        data: [
          'Task: cross-unit pass.', '',
          ...threatModelSection(audit.threatModel, []),
          ...audit.mapSection(),
          '## Files of the audit', '', ...fileMap(units), '',
          '## Findings of the audit', '', ...index, '',
          '## Items', '', ...records(group),
        ],
      }), { ids: group.map(({ id }) => id), items: group }));
    },
    close(audit) {
      const answers = audit.results('chain-analyst', 'cross');
      audit.record(answers.flatMap(({ value }) => value.findings.map((finding) => ({ finding, origin: 'agent:chain-analyst' }))));
      const ids = new Set(audit.state.findings.map(({ id }) => id));
      for (const { context, value } of [...answers, ...audit.results('historian')]) {
        audit.state.groups.push(...value.groups.filter((group) => group.ids.every((id) => ids.has(id))));
        for (const answer of value.resolutions.filter(({ verdict }) => verdict === 'unresolved')) {
          const item = (context.items ?? []).find(({ id }) => id === answer.id) ?? {};
          // A finding without a clear verdict is in the report already.
          if (item.kind === 'stated property' || answer.id.startsWith('F-')) continue;
          audit.state.owner_facts.push({
            file: item.file, line: item.line, claim: answer.claim ?? item.claim ?? item.question ?? item.package ?? answer.reason, decides: answer.decides ?? answer.reason,
          });
        }
      }
    },
  },
  { name: 'verify-cross', open: openVerify, close: closeVerify },
  {
    name: 'chains',
    open(audit) {
      const { primitive, confirmed } = classify(audit.findings());
      if (primitive.length < 2) return;
      const full = ({ id, title, file, line, attacker, impact, verification }) => ({
        id, title, place: `${file}:${line}`, attacker, impact, severity: verification.severity, would_need: verification.would_need, would_give: verification.would_give,
      });
      audit.add('chain-analyst', 'chains', packet({
        title: 'Chains',
        rules: PASS_RULES,
        extra: [PASS_BUDGET, 'For this task each finding also has the field `chain`: the ids of its links, at least two, in the order of the attack.'],
        data: [
          'Task: chains.', '', ...threatModelSection(audit.threatModel, []),
          '## Primitives', '', ...records(primitive.map(full)), '', '## Confirmed findings', '', ...records(confirmed.slice(0, 40).map(full)),
        ],
      }));
    },
    close(audit) {
      const known = new Set(audit.state.findings.map(({ id }) => id));
      const chains = audit.results('chain-analyst', 'chains').flatMap(({ value }) => value.findings).filter((finding) => finding.chain?.every((id) => known.has(id)));
      audit.record(chains.map((finding) => ({ finding, origin: 'agent:chain-analyst' })));
    },
  },
  { name: 'verify-chains', open: openVerify, close: closeVerify },
  {
    name: 'report',
    open(audit) {
      const groups = classify(audit.findings());
      const shown = [...groups.confirmed, ...groups.unclear, ...groups.primitive];
      audit.add('reporter', 'report', packet({
        title: 'Summary of the audit',
        data: [
          '## Results', '',
          ...records(shown.map(({ id, title, file, line, impact, fix, learning, verification }) => ({
            id, title, place: `${file}:${line}`, severity: verification.severity, score: verification.score, verdict: verification.verdict,
            reason: verification.reason, impact, fix, learning,
          }))), '',
          '## Refuted', '', ...records(groups.refuted.map(({ id, title, verification }) => ({ id, title, reason: verification.reason }))), '',
          '## Gaps', '', ...(audit.state.gaps.length > 0 ? audit.state.gaps.map((gap) => `- ${visible(gap)}`) : ['None.']), '',
          '## Facts for the owner', '', 'Questions that the code cannot answer. They are not gaps.', '',
          ...audit.state.owner_facts.map((fact) => `- ${fact.file ? `${visible(fact.file)}: ` : ''}${visible(fact.claim ?? '')}`), '',
          `Secrets found in the git history: ${audit.state.secrets.secrets.length}.`,
        ],
      }), { ids: shown.map(({ id }) => id) });
    },
    close: finish,
  },
];

// The steps of each workflow.
const FLOWS = {
  audit: STAGES,
  incremental: STAGES,
  'review-changes': reviewStages({ openVerify, closeVerify }),
  'threat-model': [
    {
      name: 'draft',
      open: (audit) => audit.add('cartographer', 'map', cartographerPacket({ units: audit.units(), threatModel: audit.threatModel })),
      close(audit) {
        STAGES[0].close(audit);
        const draft = audit.results('cartographer')[0]?.value.threat_model ? knowledge(audit.dossier, 'threat-model-draft.md') : null;
        audit.state.result = { draft, gaps: audit.state.gaps };
      },
    },
  ],
};

function finish(audit) {
  const { state, dossier } = audit;
  const findings = audit.findings();
  const ids = new Set(findings.map(({ id }) => id));
  const reviewed = state.units.filter(({ id }) => audit.result(id) !== null && !state.incomplete.includes(id));
  const names = new Set(reviewed.flatMap((unit) => unit.files.map((file) => file.path)));
  const unreported = loadFindings(dossier).filter(({ id, file, status }) => status === 'open' && names.has(file) && !ids.has(id));
  const current = (state.current ?? []).filter((unit) => unit.files.every((file) => contentHash(dossier.root, file.path) === file.blob));
  const kept = new Set(current.flatMap((unit) => unit.files.map((file) => file.path)));
  const before = new Set(state.before ?? []);
  // What the last audit knew about the rest of the project.
  const carried = loadFindings(dossier).filter(({ id, file, status }) => before.has(id) && !ids.has(id) && !names.has(file) && status !== 'fixed');
  const unchecked = findings.filter(({ id, status }) => !state.verified.includes(id) && !DECIDED.includes(status));
  if (unchecked.length > 0) audit.gap(`No verdict in this audit for ${unchecked.map(({ id }) => id).join(', ')}.`);

  // A unit whose files changed while the audit ran is read again next time.
  const same = reviewed.filter((unit) => unit.files.every((file) => contentHash(dossier.root, file.path) === file.blob));
  if (same.length < reviewed.length || current.length < (state.current ?? []).length) {
    audit.gap(`The files of ${reviewed.length - same.length + (state.current ?? []).length - current.length} unit(s) changed during the audit.`);
  }
  if (state.scope.length > 0) {
    state.notes.push('The audit had a scope, so the baseline of the project was not changed.');
  } else {
    saveBaseline(dossier, buildBaseline({
      root: dossier.root,
      commit: state.commit,
      threatModel: threatModelHash(dossier),
      findings: [...new Set([...ids, ...unreported.map(({ id }) => id), ...carried.map(({ id }) => id)])],
      units: [...same, ...current].map((unit) => ({ id: unit.id, files: unit.files.map((file) => file.path) })),
    }));
  }

  const reporter = audit.results('reporter')[0]?.value ?? null;
  const learned = new Set(learnings(dossier));
  const confirmed = findings.filter(({ isNew, verification }) => isNew && verification?.verdict === 'confirmed');
  const lessons = [...new Set([...(reporter?.learnings ?? []), ...confirmed.map(({ learning }) => learning).filter(Boolean)])].filter((lesson) => !learned.has(lesson));
  if (lessons.length > 0) {
    const ts = new Date().toISOString();
    appendFileSync(knowledge(dossier, 'learnings.jsonl'), lessons.map((lesson) => `${JSON.stringify({ ts, run_id: state.run_id, lesson })}\n`).join(''));
  }

  const files = writeReport(audit.dir, {
    project: dossier.id,
    commit: state.commit,
    date: state.started,
    scope: `${state.scope.length > 0 ? state.scope.join(', ') : state.current ? `what changed since the audit of ${state.since?.slice(0, 12) ?? 'the last time'}` : 'the whole project'}${state.exclude.length > 0 ? ` except ${state.exclude.join(', ')}` : ''}`,
    units: state.units.length,
    files: state.units.reduce((sum, unit) => sum + unit.files.length, 0),
    findings, groups: state.groups, owner_facts: state.owner_facts, unreported, carried, secrets: state.secrets, scan: state.scan.summary, gaps: state.gaps, notes: state.notes, reporter,
  }, { version: readJson(path.join(PLUGIN_ROOT, '.claude-plugin', 'plugin.json')).version });
  const hasDraft = existsSync(knowledge(dossier, 'threat-model-draft.md'));
  state.result = {
    files,
    baseline: state.scope.length === 0 ? path.join(dossier.privateDir, 'baseline.json') : null,
    counts: Object.fromEntries(Object.entries(classify(findings)).map(([name, list]) => [name, list.length])),
    ...(state.current ? { carried: carried.length, reviewed_units: state.units.length, current_units: state.current.length } : {}),
    history_secrets: state.secrets.secrets.length,
    gaps: state.gaps,
    threat_model: audit.threatModel !== null ? 'used' : hasDraft ? 'missing; a draft is ready' : 'missing',
  };
}

// What happened to a packet: { reply } when its agent ended, { running } when not.
function look(audit, name, entry, now) {
  const file = replyFile(audit.dir, name);
  const reply = existsSync(file) ? readJson(file) : null;
  if (reply?.round === entry.round) return { reply: reply.text };
  const folder = path.join(audit.dir, 'agents');
  const own = (existsSync(folder) ? readdirSync(folder) : []).filter((item) => item.endsWith('.json')).map((item) => readJson(path.join(folder, item)))
    .filter((agent) => agent.packet === name && agent.round === entry.round);
  if (own.some(({ finished }) => !finished)) return { running: true };
  if (own.length > 0) return { reply: '' };
  return { running: now - entry.listed < STARTING_MS };
}

// Reads the replies of the current stage. A wrong one gets a second attempt with the
// problems written into its packet; after that it is a gap.
function settle(audit, failed, now) {
  const waiting = [];
  const ready = [];
  for (const [name, entry] of Object.entries(audit.state.packets)) {
    if (entry.done || entry.stage !== audit.state.stage) continue;
    const seen = failed.includes(name) ? { reply: '' } : look(audit, name, entry, now);
    if (seen.reply === undefined) {
      (seen.running ? waiting : ready).push(name);
      continue;
    }
    const { value, errors } = readReply(entry.agent, seen.reply, { root: audit.dossier.root, ids: entry.context.ids ?? [] });
    if (errors.length > 0 && entry.round < ATTEMPTS) {
      const note = [
        '## Problems of an earlier reply', '',
        'Another agent worked on this packet, and a script rejected its reply. Do the whole task, and avoid these problems:', '',
        ...errors.slice(0, 20).map((error) => `- ${visible(error)}`), '', '',
      ].join('\n');
      const file = packetFile(audit.dir, name);
      writeAtomic(file, readFileSync(file, 'utf8').replace('\n\n', () => `\n\n${note}`));
      Object.assign(entry, { round: entry.round + 1, listed: 0 });
      ready.push(name);
      continue;
    }
    if (errors.length > 0) {
      audit.gap(`${entry.agent} ${name}: ${value === null ? 'no usable reply' : 'part of the reply was not usable'} after ${ATTEMPTS} attempts (${errors.slice(0, 3).join('; ')}).`);
      if (entry.agent === 'unit-reviewer') audit.state.incomplete.push(name);
    }
    if (value !== null) writeJson(path.join(audit.dir, 'results', `${name}.json`), value);
    entry.done = true;
  }
  return { waiting, ready };
}

const DESCRIPTION = {
  cartographer: 'Map the project',
  historian: 'Review past fixes',
  planner: 'Plan the review',
  'unit-reviewer': 'Review one unit',
  'diff-reviewer': 'Review the change',
  verifier: 'Verify findings',
  'chain-analyst': 'Analyze across units',
  reporter: 'Summarize the audit',
};

// What the main thread passes to the Agent tool.
export function launch(dir, name, agent, model) {
  return {
    subagent_type: `${AGENT_PREFIX}${agent}`,
    description: `${DESCRIPTION[agent]} (${name})`,
    ...(model ? { model } : {}),
    prompt: `Your packet is the file ${packetFile(dir, name)}. Read it first, to its last line, and do what your instructions say.`,
  };
}

// Moves the audit as far as it can go without another agent.
export function advance(dossier, dir, { failed = [], now = Date.now() } = {}) {
  return withLock(stateFile(dir), () => {
    const audit = new Audit(dossier, dir);
    const { state } = audit;
    const stages = FLOWS[state.flow];
    for (const name of failed) if (!state.packets[name] || state.packets[name].done) throw new Error(`no agent is working on a packet ${name}`);
    for (let ended = failed; state.stage !== 'done'; ended = []) {
      const at = stages.findIndex(({ name }) => name === state.stage);
      if (!state.opened) {
        stages[at].open(audit);
        state.opened = true;
      }
      const { waiting, ready } = settle(audit, ended, now);
      if (waiting.length + ready.length > 0) {
        const start = ready.slice(0, Math.max(0, state.parallel - waiting.length));
        for (const name of start) state.packets[name].listed = now;
        audit.save();
        return {
          status: start.length > 0 ? 'start' : 'wait',
          stage: state.stage,
          agents: start.map((name) => launch(dir, name, state.packets[name].agent, state.models[state.packets[name].agent])),
          working: waiting,
          queued: ready.length - start.length,
        };
      }
      stages[at].close(audit);
      state.stage = stages[at + 1]?.name ?? 'done';
      state.opened = false;
      audit.save();
    }
    return { status: 'done', ...state.result };
  });
}

const stored = (unit) => ({ id: unit.id, files: unit.files.map(({ path: name, blob, lines }) => ({ path: name, blob, lines })) });

// Which units an incremental audit reviews, and what it keeps of the last one.
export function planIncremental(dossier, units, { scope = [], exclude = [] } = {}) {
  if (scope.length > 0 || exclude.length > 0) throw new Error('an incremental audit has no scope: it reviews what changed. Use audit with a scope instead');
  const baseline = loadBaseline(dossier);
  if (!baseline) throw new Error('there is no baseline yet; run a full audit first');
  const names = units.map((unit) => ({ id: unit.id, files: unit.files.map((file) => file.path) }));
  const threatModel = threatModelHash(dossier);
  const ids = new Set(staleUnits(baseline, dossier.root, names, { threatModel }));
  return {
    stale: units.filter(({ id }) => ids.has(id)),
    current: units.filter(({ id }) => !ids.has(id)),
    before: baseline.findings,
    since: baseline.commit,
    rules_changed: baseline.threat_model !== threatModel,
  };
}

// tools: replaced in tests.
export async function start({ session, cwd = process.cwd(), home = sepHome(), scope = [], exclude = [], deps = null, only = null, incremental = false, now = new Date() }, tools = {}) {
  const flow = only ?? (incremental ? 'incremental' : 'audit');
  if (only !== null && only !== 'threat-model') throw new Error('--only must be threat-model');
  const dossier = locate(cwd, home);
  if (!isSetUp(dossier)) throw new Error('this project has no dossier yet; run setup first');
  const before = openRunOf(home, session);
  if (before?.dir && !before.closing) throw new Error('a review is already open in this session; continue it with next, or end it with stop');
  const settings = loadSettings(dossier, { scope, exclude });
  const read = readProject(dossier.root, settings);
  if (read.files.length === 0) throw new Error('there is no file to review in this scope');
  const all = makeUnits(read.files);
  const plan = incremental ? planIncremental(dossier, all, { scope, exclude }) : { stale: all };
  if (incremental && plan.stale.length === 0) return { status: 'done', nothing: 'No reviewed file changed since the last audit, and neither did the threat model.' };
  const run = openRun({ session, command: flow, cwd, home, now, dir: (id) => path.join(dossier.privateDir, 'runs', id) });
  const { summary, findings } = only ? { summary: { tools: {} }, findings: {} } : await (tools.scan ?? scan)({ root: dossier.root, home, out: path.join(run.dir, 'scan') });
  const current = Object.values(findings).flat().filter(({ cwe }) => cwe === 'CWE-798');
  const secrets = only ? { secrets: [] } : await (tools.historySecrets ?? historySecrets)(dossier.root, { current });
  const generated = read.skipped.generated ?? [];
  writeJson(stateFile(run.dir), {
    version: 1,
    flow,
    run_id: run.run_id,
    started: now.toISOString(),
    stage: FLOWS[flow][0].name,
    opened: false,
    commit: commitOf(dossier.root),
    scope: settings.scope,
    exclude: settings.exclude,
    parallel: settings.parallel,
    models: settings.models,
    deps: deps && path.resolve(deps),
    units: plan.stale.map(stored),
    ...(incremental ? { current: plan.current.map(stored), before: plan.before, since: plan.since } : {}),
    scan: { summary, findings },
    secrets,
    packets: {},
    findings: [], // ids of this audit
    verified: [], // ids with a verdict of this audit
    incomplete: [], // units without a complete review
    groups: [],
    owner_facts: [],
    gaps: [
      ...read.gaps,
      ...Object.entries(summary.tools).filter(([, { status }]) => status !== 'ok').map(([name, { status, notes }]) => `The scanner ${name} did not run (${status}): ${notes.join(' ')}`),
      ...(secrets.reason ? [`Secrets in the git history: ${secrets.reason}`] : []),
    ],
    notes: [
      ...settings.notes,
      ...(generated.length > 0 ? [`${generated.length} file(s) look generated or minified, and nobody read them: ${generated.slice(0, 10).join(', ')}.`] : []),
      ...(deps ? [] : ['The advisories of the dependencies were not looked up in OSV.']),
    ],
  });
  return { run_id: run.run_id, ...advance(dossier, run.dir, { now: now.getTime() }) };
}

// Continues the audit that is open in the session.
export function next({ session, home = sepHome(), failed = [], now = Date.now() }) {
  const run = openRunOf(home, session);
  if (!run?.dir) throw new Error('no audit is open in this session; use start');
  const result = advance(locate(run.root, home), run.dir, { failed, now });
  if (result.status === 'done') closeRun({ session, home });
  return result;
}

if (isMain(import.meta.url)) {
  try {
    const { values, positionals: [action] } = parseArgs({
      allowPositionals: true,
      options: {
        session: { type: 'string' },
        cwd: { type: 'string' },
        scope: { type: 'string', multiple: true },
        exclude: { type: 'string', multiple: true },
        deps: { type: 'string' },
        only: { type: 'string' },
        incremental: { type: 'boolean' },
        failed: { type: 'string', multiple: true },
      },
    });
    if (action === 'start') console.log(JSON.stringify(await start(values), null, 2));
    else if (action === 'next') console.log(JSON.stringify(next(values), null, 2));
    else if (action === 'stop') console.log(`Stopped ${closeRun(values).run_id}. The findings recorded so far stay in the register; there is no report and no new baseline.`);
    else throw new Error('usage: audit.mjs start | next | stop --session <id>');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
