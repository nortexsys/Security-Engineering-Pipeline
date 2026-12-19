// The packet of the diff-reviewer: the rules, the threat model, the known findings and the change.
//
// Adapted from https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/diff-review/build-packet.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: an ES module that uses the packet format of the audit. The method is in
// agents/diff-reviewer.md, and every line of data is escaped instead of fenced.

import { companionSection, frameworkSection, reviewerSection } from '../attack-classes.mjs';
import targetFiles from '../safe/target-files.cjs';
import { SEVERITIES, brief, packet, threatModelSection, visible } from '../unit-review/packets.mjs';

const BUDGET_MAX = 40;
const LISTED_FILES = 200;
const LISTED_RANGES = 200;
const KNOWN_FINDINGS = 30;
const SELECTION = { files: 200, bytes: 160000 }; // what chooses the catalogs

const ranges = (list) => list.slice(0, LISTED_RANGES).map(([from, to]) => (from === to ? `${from}` : `${from}-${to}`)).join(', ')
  + (list.length > LISTED_RANGES ? `, and ${list.length - LISTED_RANGES} more ranges` : '');

// The changed lines that the packet does not hold, in words.
export const missingText = (file) => (file.status === 'deleted' ? `${file.missingLines} removed line(s) of the deleted file` : `changed lines ${ranges(file.missing)}`);

function fileRow(file) {
  const notes = [];
  if (!file.review) notes.push(`not shown (${visible(file.reason)})`);
  else if (file.hunks.length === 0) notes.push('no lines changed');
  else if (file.missingLines === 0) notes.push('diff below');
  else notes.push(`${file.rendered ? 'diff below is partial' : 'diff not shown'}; read in the file: ${missingText(file)}`);
  if (file.promoted) notes.push('moved from a path that is not reviewed: read the whole file');
  if (file.demoted) notes.push('moved from a reviewed path: review it as source');
  if (file.link) notes.push('symbolic link, not followed');
  const name = file.status === 'renamed' ? `${visible(file.oldPath)} -> ${visible(file.path)}` : visible(file.path);
  return `- ${name} [${file.status} +${file.added} -${file.deleted}${file.mode ? `, mode ${file.mode.join(' -> ')}` : ''}] ${notes.join('; ')}`;
}

export const diffLines = (files) => files.filter((file) => file.review && file.rendered).flatMap((file) => [`--- diff of ${visible(file.path)} ---`, ...file.rendered, '--- end of diff ---', '']);

const DIFF_INTRO = 'Each line starts with its number in the file as it is now, then `+` (added) or a space (unchanged). Removed lines start with `-` and have no number.';

export const diffSection = (files) => ['## Diff', '', DIFF_INTRO, '', ...diffLines(files)];

export function changePacket({ root, change, threatModel, known }) {
  const review = change.files.filter((file) => file.review);
  const names = review.map((file) => file.path);
  const changed = review.reduce((sum, file) => sum + file.added + file.deleted, 0);
  const budget = Math.min(BUDGET_MAX, 8 + 2 * review.length + Math.floor(changed / 150));
  const texts = review.filter((file) => file.status !== 'deleted' && !file.link).slice(0, SELECTION.files)
    .map((file) => ({ path: file.path, text: (targetFiles.readTarget(root, file.path, { maxBytes: 16 * 1024 * 1024 }).text ?? '').slice(0, SELECTION.bytes) }));
  const rank = ({ severity, verification }) => SEVERITIES.indexOf(verification?.severity ?? severity);
  const shown = [...known].sort((a, b) => rank(a) - rank(b)).slice(0, KNOWN_FINDINGS);
  const tests = change.files.filter((file) => file.reason === 'test' && file.deleted > file.added + 5);
  return {
    shown: shown.map(({ id }) => id),
    text: packet({
      title: 'Change to review',
      rules: ['THREAT_MODEL_USE', 'DIFF_SEVERITY', 'CONFIDENCE', 'FINDING_FORMAT'],
      extra: [
        'For this task each finding also has the required field `change`: `introduced`, `reopened` or `exposed`.',
        `Your budget is about ${budget} tool calls.`, reviewerSection(), companionSection(texts, undefined, 'change').text, frameworkSection(texts, undefined, 'change').text,
      ],
      data: [
        ...threatModelSection(threatModel, names),
        '## Files in the change', '', ...change.files.slice(0, LISTED_FILES).map(fileRow),
        ...(change.files.length > LISTED_FILES ? [`- and ${change.files.length - LISTED_FILES} more files`] : []), '',
        ...(tests.length > 0 ? [`Tests with more lines removed than added: ${tests.slice(0, 8).map((file) => visible(file.path)).join(', ')}. Read them if a removed test checked a security property.`, ''] : []),
        ...(shown.length > 0 ? [
          '## Known findings', '', 'An earlier audit found these defects in the files of this change, before the change. The lines can be old.', '',
          ...shown.map((finding) => `- ${finding.id} ${visible(finding.file)}:${finding.line} [${finding.severity}] ${brief(finding.category, 60)}: ${brief(finding.title, 160)} Missing control: ${brief(finding.missing_control, 300)}`),
          ...(known.length > shown.length ? [`- ${known.length - shown.length} more of lower severity are not shown`] : []), '',
        ] : []),
        ...diffSection(change.files),
      ],
    }),
  };
}
