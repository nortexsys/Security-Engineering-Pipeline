// The questions that a unit reviewer cannot settle alone, as items for the
// chain-analyst: leads, open conditions, inferred findings, properties that the
// project's documents state, and advisories of its dependencies.
//
// Source: https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/unit-review/cross-unit.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: an ES module; only the items of the cross-unit pass, the stated invariants
// and the reachability of advisories. The lifecycle, entry-point, variant and
// dependency-parser passes are not ported.

import path from 'node:path';
import targetFiles from '../safe/target-files.cjs';
import { brief } from './packets.mjs';
import { listFiles } from './review-files.mjs';

export const ITEMS_PER_PACKET = 40;
const ITEM_BYTES = 90000;
const INVARIANTS = { statements: 30, bytes: 4096, length: 300, files: 400, fileBytes: 200000 };
const INVARIANT_WORD = /\b(must|never|always|only|invariants?|guarantee[sd]?)\b/i;
const SECURITY_TERM = /\b(auth\w*|permissions?|privilege\w*|tenants?|accounts?|owner\w*|secrets?|tokens?|keys?|credentials?|passwords?|sessions?|cookies?|csrf|xss|inject\w*|sanitiz\w*|escap\w*|encrypt\w*|decrypt\w*|signatures?|signed|verif\w*|validat\w*|trust\w*|untrusted|access|admins?|roles?|scopes?|isolat\w*|leak\w*|expos\w*|sensitive|pii|tls|https|certificates?|hash\w*|nonces?|replay\w*|origins?|cors|rate.?limit\w*|attackers?|security)\b/i;
const DOC_EXT = /\.(md|markdown|mdx|rst|txt|adoc)$/i;
// The statements are taken in turn from each kind of document.
const DOC_KINDS = [
  (file) => /^security$/i.test(path.posix.basename(file)) || /(^|[-_])security\.(md|markdown|mdx|rst|txt|adoc)$/i.test(path.posix.basename(file)),
  (file) => /(^|\/)(docs?|design|adrs?|rfcs?|architecture|decisions)\//i.test(file) && DOC_EXT.test(file),
  (file) => /^(AGENTS|CLAUDE)\.md$/i.test(path.posix.basename(file)),
  (file) => /^readme(\.(md|markdown|rst|txt|adoc))?$/i.test(path.posix.basename(file)),
];
const README = 3;

const number = (prefix, index) => `${prefix}-${String(index + 1).padStart(3, '0')}`;

// Sentences of a document that state a security property, each with its line.
function statements(text, isReadme) {
  const blocks = [];
  let block = null;
  let fence = false;
  let section = '';
  const flush = () => {
    if (block) blocks.push(block);
    block = null;
  };
  text.split('\n').forEach((raw, index) => {
    if (/^\s*(```|~~~)/.test(raw)) {
      flush();
      fence = !fence;
      return;
    }
    const heading = /^\s{0,3}#{1,6}\s+(.*)$/.exec(raw);
    if (fence || heading || !raw.trim()) {
      flush();
      if (heading && !fence) section = heading[1];
      return;
    }
    if (isReadme && !/secur|threat/i.test(section)) return;
    const starts = /^\s*(>\s*)*([-*+]|\d+[.)])\s+/.test(raw) || /^\s*\|/.test(raw);
    const line = raw.replace(/^\s*(>\s*)*(([-*+]|\d+[.)])\s+)?/, '').replace(/\|/g, ' ');
    if (starts || !block) {
      flush();
      block = { line: index + 1, text: line };
    } else block.text += ` ${line}`;
  });
  flush();
  return blocks.flatMap(({ line, text: body }) => body.replace(/\s+/g, ' ').trim().split(/(?<=[.!?])\s+(?=[A-Z`*([])/)
    .filter((sentence) => sentence.length >= 20 && INVARIANT_WORD.test(sentence) && SECURITY_TERM.test(sentence))
    .map((sentence) => ({ line, statement: brief(sentence, INVARIANTS.length) })));
}

export function invariantItems(root) {
  const byKind = DOC_KINDS.map(() => []);
  const seen = new Set();
  const documents = listFiles(root)
    .filter((file) => !/(^|\/)(node_modules|vendor|third_party|\.git)\//.test(file) && !/changelog/i.test(file))
    .map((file) => ({ file, kind: DOC_KINDS.findIndex((test) => test(file)) }))
    .filter(({ kind }) => kind >= 0)
    .sort((a, b) => a.file.split('/').length - b.file.split('/').length || (a.file < b.file ? -1 : 1));
  for (const { file, kind } of documents.slice(0, INVARIANTS.files)) {
    const { text } = targetFiles.readTarget(root, file, { maxBytes: INVARIANTS.fileBytes });
    for (const found of text === undefined ? [] : statements(text, kind === README)) {
      const key = found.statement.toLowerCase();
      if (!seen.has(key)) byKind[kind].push({ file, ...found });
      seen.add(key);
    }
  }
  const chosen = [];
  let bytes = 0;
  for (let round = 0; byKind.some((list) => list.length > round); round += 1) {
    for (const list of byKind) {
      const entry = list[round];
      const size = entry ? Buffer.byteLength(entry.statement) : 0;
      if (!entry || chosen.length >= INVARIANTS.statements || bytes + size > INVARIANTS.bytes) continue;
      chosen.push(entry);
      bytes += size;
    }
  }
  return chosen.map((entry, index) => ({ id: number('I', index), kind: 'stated property', ...entry }));
}

// The level of an advisory's severity, or null when the database gives none.
function advisorySeverity(value) {
  const text = String(value ?? '').trim().toLowerCase();
  if (['low', 'medium', 'high', 'critical'].includes(text)) return text;
  if (text === 'moderate') return 'medium';
  if (!/^\d+(\.\d+)?$/.test(text)) return null;
  const score = Number(text);
  return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
}

// One item for each package version with an advisory of medium or above. Advisories of
// development dependencies, and those that a scanner already reported, are left out.
export function advisoryItems(deps, findings = []) {
  const reported = findings.filter(({ category }) => category === 'vulnerable-dependency').map(({ title }) => title.split(' in ')[0]);
  const packages = new Map();
  for (const advisory of deps?.advisories ?? []) {
    if (advisory.dev || advisorySeverity(advisory.severity) === 'low') continue;
    if ([advisory.id, ...(advisory.aliases ?? [])].some((id) => reported.includes(id))) continue;
    const key = `${advisory.ecosystem} ${advisory.package} ${advisory.version}`;
    if (!packages.has(key)) {
      packages.set(key, { kind: 'advisory', ecosystem: advisory.ecosystem, package: advisory.package, version: advisory.version, direct: advisory.direct, lockfiles: advisory.lockfiles, advisories: [] });
    }
    packages.get(key).advisories.push({
      id: advisory.id, severity: advisory.severity, summary: advisory.summary, fixed: (advisory.fixed ?? []).join(', '),
      affected_symbols: (advisory.symbols ?? []).join('; '), details: brief(advisory.details, 1500),
    });
  }
  return [...packages.values()].map((item, index) => ({ id: number('A', index), ...item }));
}

// reviews: [{ unit, value }], the replies of the unit reviewers.
// findings: the findings of this audit with their verdicts.
export function crossItems({ reviews, findings }) {
  const near = (entry) => findings.some((finding) => finding.file === entry.file && Math.abs(finding.line - (entry.line ?? -10)) <= 3);
  const leads = reviews.flatMap(({ unit, value }) => value.leads.filter((lead) => !near(lead)).map((lead) => ({ ...lead, from: unit })));
  const open = reviews.flatMap(({ unit, value }) => value.open.map((item) => ({ ...item, from: unit })));
  const unclear = findings.filter((finding) => finding.verification?.verdict === 'unclear');
  const items = [
    ...leads.map((lead, index) => ({ id: number('L', index), kind: 'lead', ...lead })),
    ...open.map((item, index) => ({ id: number('O', index), kind: 'open condition', ...item })),
    ...unclear.map(({ id, title, file, line, attacker, missing_control, impact, verification }) => ({
      id, kind: 'finding without a clear verdict', title, file, line, attacker, missing_control, impact, why_unclear: verification.reason,
    })),
  ];
  return items.sort((a, b) => ((a.file ?? '') < (b.file ?? '') ? -1 : (a.file ?? '') > (b.file ?? '') ? 1 : a.id < b.id ? -1 : 1));
}

// Consecutive items, so that those of one part of the code are in one packet.
export function chunk(items, max = ITEMS_PER_PACKET) {
  const groups = [];
  let bytes = 0;
  for (const item of items) {
    const size = JSON.stringify(item).length;
    if (groups.length === 0 || groups.at(-1).length >= max || bytes + size > ITEM_BYTES) {
      groups.push([]);
      bytes = 0;
    }
    groups.at(-1).push(item);
    bytes += size;
  }
  return groups;
}
