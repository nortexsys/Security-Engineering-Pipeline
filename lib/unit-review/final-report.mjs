// Writes the result of an audit: report.md for people, audit.sarif for tools and
// final.json for scripts. No agent writes any of them.
//
// The sections and the rule that every gap is named are adapted from
// https://github.com/cloudflare/security-audit-skill,
//   skills/security-audit/unit-review/final-report.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// The SARIF output follows the idea of reference/core/sarif.py of https://github.com/google/mantis.

import path from 'node:path';
import { writeAtomic, writeJson } from '../files.mjs';
import { SEVERITIES, visible } from './packets.mjs';

// Text from agents and reviewed code inside Markdown: one line, no HTML, links, images or table breaks.
export const text = (value) => visible(String(value ?? '').replace(/\s+/g, ' ').trim()).replace(/[\\`*_[\]<>|]/g, '\\$&').replace(/(https?):\/\//gi, '$1:\u200b//');
export const code = (value) => `\`${visible(String(value ?? '')).replaceAll('`', "'")}\``;
export const place = (item) => code(item.line ? `${item.file}:${item.line}` : item.file);

const severityOf = (finding) => finding.verification?.severity ?? finding.severity;
const rank = (a, b) => SEVERITIES.indexOf(severityOf(a)) - SEVERITIES.indexOf(severityOf(b))
  || (b.verification?.score ?? 0) - (a.verification?.score ?? 0) || (a.id < b.id ? -1 : 1);
const DECIDED = ['accepted', 'false_positive'];

export function classify(findings) {
  const groups = { confirmed: [], unclear: [], primitive: [], refuted: [], unverified: [], decided: [] };
  for (const finding of [...findings].sort(rank)) {
    groups[DECIDED.includes(finding.status) ? 'decided' : finding.verification?.verdict ?? 'unverified'].push(finding);
  }
  return groups;
}

function details(finding) {
  const { verification: check } = finding;
  return [
    `### ${finding.id} · ${severityOf(finding)} · ${text(finding.title)}`, '',
    `- **Place:** ${place(finding)} (${text(finding.category)}, ${finding.cwe})`,
    `- **Verdict:** ${check ? `${check.verdict}, score ${check.score}/10. ${text(check.reason)}` : 'not verified'}${check?.evidence ? ` Evidence: ${text(check.evidence)}` : ''}`,
    ...(check && check.severity !== finding.severity ? [`- **Severity:** ${check.severity} (first reported as ${finding.severity})`] : []),
    `- **Attacker:** ${text(finding.attacker)}`,
    '- **Path:**', ...finding.path.map((step) => `  - ${step.kind} ${place(step)}: ${text(step.description)}`),
    `- **Missing control:** ${text(finding.missing_control)}`,
    `- **Impact:** ${text(finding.impact)}`,
    `- **Fix:** ${text(finding.fix)}`,
    ...(check?.would_need ? [`- **An attack would also need:** ${text(check.would_need)}`, `- **It would give:** ${text(check.would_give)}`] : []),
    ...(finding.chain ? [`- **Chain of:** ${finding.chain.join(' → ')}`] : []),
    ...(finding.threat_model_conflict ? [`- **Against the threat model:** ${text(finding.threat_model_conflict)}`] : []),
    `- **Reported by:** ${finding.origin}${finding.isNew === false ? `; known since ${finding.first_seen.slice(0, 10)}` : '; new in this audit'}`, '',
  ];
}

const row = (finding, reason) => `- ${finding.id} ${place(finding)} ${text(finding.title)}${reason ? `: ${text(reason)}` : ''}`;
const section = (title, lines, intro) => (lines.length === 0 ? [] : [`## ${title}`, '', ...(intro ? [intro, ''] : []), ...lines, ...(lines.at(-1) === '' ? [] : [''])]);

// result: { project, commit, date, scope, units, files, findings, groups, owner_facts,
//   unreported, carried, secrets, scan, gaps, notes, reporter }
export function renderReport(result) {
  const groups = classify(result.findings);
  const main = [...groups.confirmed, ...groups.unclear, ...groups.unverified].sort(rank);
  const count = (list) => SEVERITIES.map((level) => [level, list.filter((finding) => severityOf(finding) === level).length]).filter(([, n]) => n > 0)
    .map(([level, n]) => `${n} ${level}`).join(', ') || 'none';
  const priorities = (result.reporter?.priorities ?? []).map(({ id, why }) => `- **${id}**: ${text(why)}`);
  const hidden = result.secrets.secrets;
  return [
    '# Security audit', '',
    '> Private: this report describes defects that may not be fixed yet. Do not commit it or publish it.', '',
    `- **Project:** ${text(result.project)}`, `- **Commit:** ${result.commit ?? 'no git commit'}`, `- **Date:** ${result.date.slice(0, 10)}`,
    `- **Scope:** ${text(result.scope)}; ${result.files} file(s) in ${result.units} unit(s)`,
    `- **Confirmed:** ${count(groups.confirmed)}`, `- **Unclear:** ${count(groups.unclear)}`,
    `- **Weaknesses that cannot be exploited alone:** ${groups.primitive.length}`, `- **Refuted:** ${groups.refuted.length}`,
    `- **Gaps:** ${result.gaps.length}`, '',
    ...section('Summary', result.reporter?.summary ? [text(result.reporter.summary)] : []),
    ...section('What to fix first', priorities),
    ...section('Gaps of this audit', result.gaps.map((gap) => `- ${text(gap)}`), 'These parts were not checked, or not completely. No finding there does not mean that they are safe.'),
    ...section('Findings', main.flatMap(details)),
    ...(main.length === 0 ? ['## Findings', '', 'No confirmed or unclear finding.', ''] : []),
    ...section('Weaknesses that cannot be exploited alone', groups.primitive.flatMap(details)),
    ...section('Secrets in the git history', hidden.map((secret) => `- ${text(secret.rule)} in ${code(secret.file)}, last in commit ${secret.commit} of ${secret.date} (${secret.commits} commit(s))${secret.in_current_files ? '. The file still has a secret today: see the findings' : ''}`),
      'These were committed at some point. Removing them from the files does not protect them: revoke each one that was real. The values are not stored here. These results come from a scanner and no agent verified them.'),
    ...section('Same root cause', result.groups.map((group) => `- ${group.ids.join(', ')}: ${text(group.root_cause)}`)),
    ...section('Facts for the owner', result.owner_facts.map((fact) => `- ${fact.file ? `${place(fact)} ` : ''}${text(fact.claim ?? fact.question ?? fact.statement ?? fact.id)} Decides: ${text(fact.decides)}`),
      'Nobody could settle these from the code. Each one names the fact that decides it.'),
    ...section('Known findings that nobody reported again', result.unreported.map((finding) => row(finding)), 'This is not proof of a fix. Read the code, then mark the fixed ones.'),
    ...section('Carried over from earlier audits', (result.carried ?? []).filter(({ status, verification }) => status === 'open' && verification?.verdict !== 'refuted')
      .map((finding) => row(finding, `${severityOf(finding)}, ${finding.verification?.verdict ?? 'not verified'}`)), 'The files of these findings did not change, so nobody read them again.'),
    ...section('Decided by the owner', groups.decided.map((finding) => row(finding, `${finding.status}. ${finding.history.at(-1).reason}`))),
    ...section('Refuted', groups.refuted.map((finding) => row(finding, finding.verification.reason)), 'The verifier is a model too: read the reason before you forget about one.'),
    ...section('Scanners', [
      ...Object.entries(result.scan.tools).map(([name, tool]) => `- ${name}: ${tool.status}. ${tool.notes.map(text).join(' ')}`),
      `- gitleaks on the git history: ${result.secrets.status}. ${text(result.secrets.reason ?? '')}`,
      ...result.scan.warnings.map((warning) => `- Warning: ${text(warning)}`),
    ]),
    ...section('Notes', result.notes.map((note) => `- ${text(note)}`)),
    ...section('Learnings', (result.reporter?.learnings ?? []).map((lesson) => `- ${text(lesson)}`)),
  ].join('\n').trimEnd().concat('\n');
}

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
const SCORE = { critical: '9.5', high: '8.0', medium: '5.5', low: '2.0' };

// Refuted findings and those the owner decided on are left out.
export function renderSarif(findings, { version }) {
  const groups = classify(findings);
  const shown = [...groups.confirmed, ...groups.unclear, ...groups.unverified, ...groups.primitive];
  const location = (item, message) => ({
    physicalLocation: { artifactLocation: { uri: encodeURI(item.file), uriBaseId: '%SRCROOT%' }, region: { startLine: item.line } },
    ...(message ? { message: { text: visible(message) } } : {}),
  });
  const rules = [...new Map(shown.map((finding) => [finding.category, {
    id: finding.category, shortDescription: { text: finding.category }, properties: { tags: ['security', finding.cwe], 'security-severity': SCORE[severityOf(finding)] },
  }])).values()];
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'Security Engineering Pipeline', version, informationUri: 'https://github.com/nortexsys/Security-Engineering-Pipeline', rules } },
      results: shown.map((finding) => ({
        ruleId: finding.category,
        level: LEVEL[severityOf(finding)],
        message: { text: visible(`${finding.title}. ${finding.verification?.verdict === 'primitive' ? `Cannot be exploited alone; it would need: ${finding.verification.would_need} ` : ''}${finding.impact} Fix: ${finding.fix}`) },
        locations: [location(finding)],
        codeFlows: [{ threadFlows: [{ locations: finding.path.map((step) => ({ location: location(step, step.description) })) }] }],
        partialFingerprints: { 'findingId/v1': finding.id },
        properties: { severity: severityOf(finding), verdict: finding.verification?.verdict ?? 'not verified', origin: finding.origin },
      })),
    }],
  };
}

export function writeReport(dir, result, { version }) {
  const files = { report: path.join(dir, 'report.md'), sarif: path.join(dir, 'audit.sarif'), json: path.join(dir, 'final.json') };
  writeAtomic(files.report, renderReport(result));
  writeJson(files.sarif, renderSarif(result.findings, { version }));
  writeJson(files.json, result);
  return files;
}
