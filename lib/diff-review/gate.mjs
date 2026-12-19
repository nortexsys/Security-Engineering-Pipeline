// The verdict on a change, and its report.
//
// The idea of a gate with a policy, and the rule that a review of a part of the change
// never passes, come from https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/diff-review/gate.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: rewritten for our finding format. Only a verdict `refuted` or `primitive` of the
// verifier lifts a block (decision in docs/STATUS.md): a lower severity or a doubt does not.

import path from 'node:path';
import { writeAtomic, writeJson } from '../files.mjs';
import { code, place, renderSarif, text } from '../unit-review/final-report.mjs';
import { SEVERITIES } from '../unit-review/packets.mjs';
import { missingText } from './diff-packet.mjs';

const CONFIDENCES = ['high', 'medium', 'low'];
const DISCARDED = ['refuted', 'primitive'];
const DECIDED = ['accepted', 'false_positive'];
export const FAIL_ON = [...SEVERITIES, 'never'];

// Why a finding blocks the change, or why not.
export function judge(finding, failOn = 'high') {
  const { verification: check } = finding;
  const serious = (severity) => failOn !== 'never' && SEVERITIES.indexOf(severity) <= SEVERITIES.indexOf(failOn);
  if (DECIDED.includes(finding.status)) return { blocks: false, why: `the owner marked it as ${finding.status.replace('_', ' ')}` };
  if (DISCARDED.includes(check?.verdict)) return { blocks: false, why: check.verdict === 'refuted' ? 'the verifier refuted it' : 'it cannot be exploited alone' };
  if (serious(finding.severity) && CONFIDENCES.indexOf(finding.confidence) <= 1) return { blocks: true };
  if (check?.verdict === 'confirmed' && serious(check.severity)) return { blocks: true };
  if (failOn === 'never') return { blocks: false, why: 'blocking is off' };
  return { blocks: false, why: serious(finding.severity) ? 'its confidence is low and the verifier did not confirm it' : `its severity is below ${failOn}` };
}

// result: { project, base, commit, files, findings, known, gaps, notes, updates, failOn, scan }
export function decide(result) {
  const judged = result.findings.map((finding) => ({ finding, ...judge(finding, result.failOn) }))
    .sort((a, b) => Number(b.blocks) - Number(a.blocks) || SEVERITIES.indexOf(a.finding.severity) - SEVERITIES.indexOf(b.finding.severity) || (a.finding.id < b.finding.id ? -1 : 1));
  const open = judged.filter(({ finding }) => !DECIDED.includes(finding.status) && finding.verification?.verdict !== 'refuted');
  const verdict = judged.some(({ blocks }) => blocks) ? 'block' : open.length > 0 || result.gaps.length > 0 ? 'warn' : 'pass';
  return { verdict, judged, open };
}

const MEANING = {
  pass: 'No new security defect was found.',
  warn: 'Nothing blocks this change, but read the points below.',
  block: 'Correct the blocking findings before this change is merged.',
};

function details({ finding, blocks, why }) {
  const { verification: check } = finding;
  return [
    `### ${finding.id} · ${finding.severity} · ${text(finding.title)}`, '',
    `- **Place:** ${place(finding)} (${text(finding.category)}, ${finding.cwe}), ${finding.change ?? 'introduced'} by this change, confidence ${finding.confidence}`,
    `- **Blocks:** ${blocks ? 'yes' : `no, ${why}`}`,
    `- **Verifier:** ${check ? `${check.verdict}${check.severity === finding.severity ? '' : `, severity ${check.severity}`}. ${text(check.reason)}${check.evidence ? ` Evidence: ${text(check.evidence)}` : ''}` : ['critical', 'high', 'medium'].includes(finding.severity) ? 'no verdict' : 'not asked, since only findings of medium severity or above are checked'}`,
    ...(check?.would_need ? [`- **An attack would also need:** ${text(check.would_need)}`] : []),
    `- **Attacker:** ${text(finding.attacker)}`,
    '- **Path:**', ...finding.path.map((step) => `  - ${step.kind} ${place(step)}: ${text(step.description)}`),
    `- **Missing control:** ${text(finding.missing_control)}`, `- **Impact:** ${text(finding.impact)}`, `- **Fix:** ${text(finding.fix)}`,
    ...(finding.threat_model_conflict ? [`- **Against the threat model:** ${text(finding.threat_model_conflict)}`] : []),
    `- **Reported by:** ${finding.origin}`, '',
  ];
}

const section = (title, lines, intro) => (lines.length === 0 ? [] : [`## ${title}`, '', ...(intro ? [intro, ''] : []), ...lines, ...(lines.at(-1) === '' ? [] : [''])]);

export function renderReview(result) {
  const { verdict, judged, open } = decide(result);
  const blocking = judged.filter(({ blocks }) => blocks);
  const refuted = judged.filter(({ finding }) => finding.verification?.verdict === 'refuted' && !DECIDED.includes(finding.status));
  const decided = judged.filter(({ finding }) => DECIDED.includes(finding.status));
  const skipped = result.files.filter((file) => !file.review && file.reason !== 'no lines changed');
  return [
    `# Security review of the change: ${verdict}${result.gaps.length > 0 ? ' (incomplete)' : ''}`, '',
    `**${MEANING[verdict]}**`, '',
    `- **Project:** ${text(result.project)}`, `- **Change:** the working tree at ${result.commit.slice(0, 12)} against ${text(result.base.ref)} (${result.base.from.slice(0, 12)})`,
    `- **Reviewed:** ${result.files.filter((file) => file.review).length} of ${result.files.length} changed file(s)`,
    `- **New findings:** ${open.length}, ${blocking.length} of them blocking`, `- **Policy:** ${result.failOn === 'never' ? 'nothing blocks' : `new findings of severity ${result.failOn} or above block`}`, '',
    ...section('Gaps', result.gaps.map((gap) => `- ${text(gap)}`), 'These parts were not checked. No finding there does not mean that they are safe.'),
    ...section('Blocking findings', blocking.flatMap(details)),
    ...section('Other findings', open.filter(({ blocks }) => !blocks).flatMap(details)),
    ...section('Refuted', refuted.map(({ finding }) => `- ${finding.id} ${place(finding)} ${text(finding.title)}: ${text(finding.verification.reason)}`), 'The verifier is a model too: read the reason.'),
    ...section('Decided by the owner', decided.map(({ finding }) => `- ${finding.id} ${place(finding)} ${text(finding.title)}: ${finding.status}. ${text(finding.history.at(-1).reason)}`)),
    ...section('Known before this change', result.known.map((finding) => `- ${finding.id} ${place(finding)} [${finding.severity}] ${text(finding.title)}`), 'The reviewer saw these defects again. An earlier audit found them, and they do not count against this change.'),
    ...section('Suggestions for the threat model', result.updates.map((update) => `- ${text(update)}`)),
    ...section('Not reviewed', skipped.slice(0, 50).map((file) => `- ${code(file.path)}: ${text(file.reason)}`)),
    ...section('Scanners', [...Object.entries(result.scan.tools).map(([name, tool]) => [`- ${name}: ${tool.status}`, ...(tool.status === 'ok' ? [`${Object.values(tool.findings ?? {}).reduce((sum, n) => sum + n, 0)} result(s)`] : [])].join(', ') + `. ${tool.notes.map(text).join(' ')}`)], 'They read the changed files only. A result that is the same defect as a finding of the reviewer is listed once, under the reviewer.'),
    ...section('Notes', result.notes.map((note) => `- ${text(note)}`)),
    'One pass over a change is not proof that it is safe, and it does not replace a human review.',
  ].join('\n').concat('\n');
}

export function coverageGaps(files) {
  return files.filter((file) => file.review && file.missingLines > 0)
    .map((file) => `The change is larger than the packet. The reviewer was told to read these in the file, and nobody checked that it did: ${file.path}, ${missingText(file)}.`);
}

export function writeReview(dir, result, { version }) {
  const { verdict, judged, open } = decide(result);
  const files = { report: path.join(dir, 'review.md'), sarif: path.join(dir, 'review.sarif'), json: path.join(dir, 'review.json') };
  writeAtomic(files.report, renderReview(result));
  writeJson(files.sarif, renderSarif(result.findings, { version }));
  const { files: changed, ...rest } = result;
  writeJson(files.json, { verdict, ...rest, files: changed.map(({ path: name, status, review, reason }) => ({ path: name, status, review, reason })) });
  const line = ({ finding, blocks }) => ({ id: finding.id, severity: finding.severity, blocks, place: `${finding.file}:${finding.line}`, verifier: finding.verification?.verdict ?? 'not asked' });
  return { verdict, files, findings: judged.filter((item) => open.includes(item)).map(line) };
}
