// Writes the packets: the file that each agent of an audit works from. The text above
// the marker line is the audit's own instructions, the text below it is data.
//
// The layout and the limits are adapted from https://github.com/cloudflare/security-audit-skill,
//   skills/security-audit/unit-review/{plan-units,merge-units,cross-unit}.cjs
//   at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { companionSection, frameworkSection, reviewerSection } from '../attack-classes.mjs';
import { PLUGIN_ROOT } from '../paths.mjs';
import { focusThreatModel, parseThreatModel } from './threat-model-format.mjs';

export const MARKER = '=== AUDIT DATA ===';
export const END_MARKER = '=== END OF AUDIT DATA ===';
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const BUDGET = 12; // tool calls that a reviewer may spend outside its unit
const INLINE_FILE_BYTES = 160000; // a larger file is not shown: the reviewer reads it in parts
const THREAT_MODEL_BYTES = 60000;
const LISTED_FILES = 300;
const KNOWN_FINDINGS = 40;
const LINE = 400; // a read tool can cut a long line

const UNSAFE = /[\u0000-\u0008\u000A-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\uFFF9-\uFFFB]|[\u{E0000}-\u{E007F}]/gu;

// Text as one visible line: each control or invisible character becomes an escape.
export const visible = (text) => String(text).replace(UNSAFE, (c) => `\\u${c.codePointAt(0).toString(16).padStart(4, '0')}`);
export const brief = (text, max = 1200) => visible(String(text ?? '').replace(/\s+/g, ' ').trim()).slice(0, max);

const parts = new Map(readFileSync(path.join(PLUGIN_ROOT, 'lib', 'unit-review', 'prompt-parts.md'), 'utf8').replaceAll('\r\n', '\n')
  .split(/\n(?=## )/).slice(1).map((block) => [/^## ([A-Z_]+)\n/.exec(block)[1], block.slice(block.indexOf('\n') + 1).trim()]));

export function part(name) {
  if (!parts.has(name)) throw new Error(`prompt-parts.md has no part ${name}`);
  return parts.get(name);
}

// rules: names of prompt parts. extra: more instruction text. data: lines below the marker.
export function packet({ title, rules = [], extra = [], data }) {
  return [`# ${title}`, '', ...[...rules.map(part), ...extra.filter(Boolean)].flatMap((text) => [text, '']), MARKER, '', ...data, '', END_MARKER, ''].join('\n');
}

function wrap(text) {
  const lines = [];
  let line = '';
  for (const word of text.split(' ')) {
    for (let rest = word; rest.length > 0; rest = rest.slice(LINE)) {
      const piece = rest.slice(0, LINE);
      if (line && line.length + 1 + piece.length > LINE) {
        lines.push(line);
        line = piece;
      } else line = line ? `${line} ${piece}` : piece;
    }
  }
  return line ? [...lines, line] : lines;
}

// Records as text: one block for each, one field per line. Continuation lines are
// indented, so a value cannot imitate another field or another record.
export function records(list) {
  const out = [];
  const field = (key, value) => {
    if (value === undefined || value === null || value === '') return;
    if (typeof value === 'object') {
      for (const [name, item] of Object.entries(value)) field(Array.isArray(value) ? `${key}[${name}]` : `${key}.${name}`, item);
      return;
    }
    const [first = '', ...rest] = wrap(brief(value, 8000));
    out.push(`${key}: ${first}`, ...rest.map((line) => `  ${line}`));
  };
  for (const { id, ...record } of list) {
    out.push(`--- ${brief(id, 80)}`);
    for (const [key, value] of Object.entries(record)) field(key, value);
  }
  return out;
}

// The threat model for some files. When it is long, the surfaces that none of the
// files belongs to are reduced to their heading and paths.
export function threatModelSection(text, files) {
  if (!text?.trim()) return ['## Threat model', '', 'This project has no threat model. State the attacker that you assume.', ''];
  const surfaces = parseThreatModel(text);
  const touched = surfaces.filter((surface) => files.some((file) => surface.patterns.some((pattern) => pattern.test(file)))).map(({ id }) => id);
  let shown = text;
  if (shown.length > THREAT_MODEL_BYTES) shown = focusThreatModel(text, surfaces, new Set(touched)).text;
  if (shown.length > THREAT_MODEL_BYTES) shown = `${shown.slice(0, THREAT_MODEL_BYTES)}\n[cut at ${THREAT_MODEL_BYTES} characters]`;
  return [
    '## Threat model', '',
    ...(touched.length > 0 ? [`Surfaces with files of this packet: ${touched.join(', ')}.`, ''] : []),
    ...shown.trim().split('\n').map(visible), '',
  ];
}

// The files of the audit with their units. A long list becomes one line per folder,
// except for the folders of this unit.
export function fileMap(units, self = null) {
  const own = new Set((self?.files ?? []).map((file) => path.posix.dirname(file.path)));
  const all = units.reduce((sum, unit) => sum + unit.files.length, 0);
  const lines = [];
  const folders = new Map();
  for (const unit of units) {
    for (const file of unit.files) {
      const folder = path.posix.dirname(file.path);
      if (all <= LISTED_FILES || own.has(folder)) {
        lines.push(`- ${visible(file.path)} (${file.lines} lines, ${unit.id === self?.id ? 'this unit' : unit.id})`);
      } else {
        const row = folders.get(folder) ?? { files: 0, units: new Set() };
        row.files += 1;
        row.units.add(unit.id);
        folders.set(folder, row);
      }
    }
  }
  const rows = [...folders];
  for (const [folder, row] of rows.slice(0, LISTED_FILES)) {
    const ids = [...row.units];
    lines.push(`- ${visible(folder)}/ (${row.files} files, ${ids.length > 2 ? `${ids[0]} to ${ids.at(-1)}` : ids.join(', ')})`);
  }
  if (rows.length > LISTED_FILES) lines.push(`- [${rows.length - LISTED_FILES} more folders not listed]`);
  return lines;
}

export function fileSources(files) {
  return files.flatMap((file) => {
    if (file.bytes > INLINE_FILE_BYTES) {
      return [`--- file: ${visible(file.path)} (${file.lines} lines, not shown) ---`, 'Too large for the packet. Read all of it with the Read tool, in parts.', '--- end of file ---', ''];
    }
    // Each line starts with its number, so code cannot write a line that looks like a part of the packet.
    return [`--- file: ${visible(file.path)} (${file.lines} lines) ---`, ...file.text.map((line, index) => `${index + 1}\t${visible(line.replace(/\r$/, ''))}`), '--- end of file ---', ''];
  });
}

const rank = (finding) => SEVERITIES.indexOf(finding.verification?.severity ?? finding.severity);

// What the register already holds for some files, so that a defect keeps its id.
export function knownSection(findings, files) {
  const names = new Set(files);
  const known = findings.filter(({ file, status }) => names.has(file) && status !== 'fixed').sort((a, b) => rank(a) - rank(b)).slice(0, KNOWN_FINDINGS);
  if (known.length === 0) return [];
  return [
    '## Known findings', '',
    'Earlier reviews or scanners reported these in the files of this packet. They can be wrong, and the lines can be old: the code decides. When one is still present, report it and put its id in `previous`. They do not limit the review.', '',
    ...known.map((finding) => `- ${finding.id} ${visible(finding.file)}:${finding.line} [${finding.severity}] ${brief(finding.category, 60)}: ${brief(finding.title, 160)}`), '',
  ];
}

// plan: what the planner said about this unit: { focus: [text], catalogs: [file name] }.
export function unitPacket({ unit, units, commit, threatModel, known, map = null, plan = {} }) {
  const names = unit.files.map((file) => file.path);
  const texts = unit.files.map((file) => ({ path: file.path, text: file.text.join('\n') }));
  const companions = companionSection(texts, undefined, 'unit', plan.catalogs ?? []);
  const frameworks = frameworkSection(texts);
  const near = (map?.components ?? []).filter((component) => names.some((name) => name.startsWith(component.path)));
  return {
    companions: companions.chosen,
    frameworks: frameworks.chosen,
    text: packet({
      title: `Unit ${unit.id}`,
      rules: ['CANDIDATE_RULES', 'THREAT_MODEL_USE', 'SEVERITY', 'CONFIDENCE', 'FINDING_FORMAT'],
      extra: [`Your budget is about ${BUDGET} tool calls for files outside your unit.`, reviewerSection(), companions.text, frameworks.text],
      data: [
        '## Audit', '',
        `- Unit ${unit.id}, one of ${units.length}: ${names.length} file(s), ${unit.files.reduce((sum, file) => sum + file.lines, 0)} lines.`,
        ...(commit ? [`- Commit: ${commit}.`] : []), '',
        ...(plan.focus?.length ? ['## Focus', '', 'The planner of this audit suggests these questions. They come first, and they do not limit the review.', '', ...plan.focus.map((text) => `- ${brief(text, 400)}`), ''] : []),
        ...threatModelSection(threatModel, names),
        ...(near.length > 0 ? ['## Map of this part of the project', '', ...records(near.map(({ path: id, ...rest }) => ({ id, ...rest }))), ''] : []),
        '## Files of the audit', '', 'Read a file of another unit when you need it to decide.', '', ...fileMap(units, unit), '',
        ...knownSection(known, names),
        '## Files of this unit', '', ...fileSources(unit.files),
      ],
    }),
  };
}
