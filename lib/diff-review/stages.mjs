// The steps of a change review (DESIGN §9): review, verify, verdict. lib/audit.mjs runs
// them, so retries, gaps and the access hook work as in an audit.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { loadFindings } from '../findings.mjs';
import { PLUGIN_ROOT } from '../paths.mjs';
import { writeReview } from './gate.mjs';
import { diffSection } from './diff-packet.mjs';

const VERIFIED = ['critical', 'high', 'medium'];

export const CHECK_RULES = [
  '### Findings on a change', '',
  'These findings are about one change, and `change` says how the change caused each one. Use the diff to see what it added and removed. There is one more reason to refute: the same defect was reachable in the same way before the change, and the change does not make it worse.',
].join('\n');

export function reviewStages({ openVerify, closeVerify }) {
  return [
    {
      name: 'review',
      open(audit) {
        if (audit.state.change.packet) audit.add('diff-reviewer', 'change', audit.state.change.packet, { ids: audit.state.change.known });
        delete audit.state.change.packet; // it is in its own file now
      },
      close(audit) {
        const [made] = audit.results('diff-reviewer');
        const own = (made?.value.findings ?? []).map((finding) => ({ finding, origin: 'agent:diff-reviewer' }));
        const scanners = Object.entries(audit.state.scan.findings).flatMap(([tool, list]) => list.map((finding) => ({ finding, origin: `deterministic:${tool}` })));
        audit.record([...own, ...scanners]);
      },
    },
    {
      name: 'verify',
      open: (audit) => openVerify(audit, {
        wanted: ({ severity }) => VERIFIED.includes(severity), severity: 'DIFF_SEVERITY', extra: [CHECK_RULES], data: diffSection(audit.state.change.files),
      }),
      close(audit) {
        closeVerify(audit);
        finishReview(audit);
      },
    },
  ];
}

function finishReview(audit) {
  const { state, dossier } = audit;
  const made = audit.results('diff-reviewer')[0]?.value ?? { known: [], not_reviewed: [], threat_model_updates: [], notes: '' };
  // A verdict of an earlier run was given on other code.
  const findings = audit.findings().map(({ verification, ...finding }) => (state.verified.includes(finding.id) ? { ...finding, verification } : finding));
  const unchecked = findings.filter(({ id, severity, status }) => status === 'open' && VERIFIED.includes(severity) && !state.verified.includes(id));
  if (unchecked.length > 0) audit.gap(`The verifier gave no verdict for ${unchecked.map(({ id }) => id).join(', ')}.`);
  const seen = new Set([...made.known, ...state.change.scanned]);
  const { version } = JSON.parse(readFileSync(path.join(PLUGIN_ROOT, '.claude-plugin', 'plugin.json'), 'utf8'));
  const written = writeReview(audit.dir, {
    project: dossier.id, base: state.change.base, commit: state.commit, files: state.change.files, findings,
    known: loadFindings(dossier).filter(({ id }) => seen.has(id)), gaps: [...state.gaps, ...made.not_reviewed.map((text) => `The reviewer did not finish: ${text}`)],
    notes: [...state.notes, ...(made.notes ? [`Reviewer: ${made.notes}`] : [])], updates: made.threat_model_updates, failOn: state.change.fail_on, scan: state.scan.summary,
  }, { version });
  state.result = { ...written, gaps: state.gaps, warnings: state.notes };
}
