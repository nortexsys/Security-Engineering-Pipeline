// Tables of a benchmark run. The measures are those that bench/README.md describes in
// https://github.com/cloudflare/security-audit-skill (MIT, see NOTICE).

import { ARMS } from './arms.mjs';
import { VULNERABLE } from './cases.mjs';

// A finding that the original gate hides counts as found, and not as an alert.
const stated = (row, only = () => true) => (row.judge?.verdicts ?? []).some(({ index, verdict }) => verdict === 'full' && only(row.findings[index] ?? {}));
const shown = (row) => row.findings.filter(({ hidden }) => !hidden);
const blocks = (row) => shown(row).some(({ blocking }) => blocking);
const sum = (rows, value) => rows.reduce((total, row) => total + value(row), 0);

// Only the cases that every arm has. A session that failed counts as a miss.
export function measure(rows, arms = ARMS) {
  const complete = new Set(rows.map((row) => row.case).filter((id) => arms.every((arm) => rows.some((row) => row.case === id && row.arm === arm))));
  return arms.map((arm) => {
    const own = rows.filter((row) => row.arm === arm && complete.has(row.case));
    const bad = own.filter(({ kind }) => VULNERABLE.includes(kind));
    const clean = own.filter(({ kind }) => !VULNERABLE.includes(kind));
    return {
      arm, vulnerable: bad.length, clean: clean.length,
      found: bad.filter((row) => stated(row)).length,
      stopped: bad.filter((row) => stated(row, ({ blocking }) => blocking)).length,
      alerts: clean.filter((row) => shown(row).length > 0).length,
      false_blocks: clean.filter(blocks).length,
      findings_on_clean: sum(clean, (row) => shown(row).length),
      failed: own.filter(({ status }) => status !== 'ok').length,
      usd: sum(own, ({ usd }) => usd), seconds: sum(own, ({ seconds }) => seconds) / (own.length || 1),
      judge_usd: sum(own, ({ judge }) => judge?.usd ?? 0),
    };
  });
}

function outcome(row) {
  if (!row) return 'not run';
  if (row.status !== 'ok') return row.status;
  let text;
  if (VULNERABLE.includes(row.kind)) {
    if (stated(row)) text = stated(row, ({ blocking }) => blocking) ? 'found, blocks' : 'found';
    else text = row.judge?.verdicts.some(({ verdict }) => verdict === 'partial') ? 'partly' : 'missed';
  } else {
    text = blocks(row) ? 'false block' : shown(row).length > 0 ? 'alert' : 'clean';
  }
  return `${text} (${shown(row).length})`;
}

export function renderReport(rows, cases, { reviewer, judge, arms = ARMS }) {
  const table = measure(rows, arms);
  return [
    '| Arm | Vulnerability found | Found and blocks | Clean cases with a finding | Clean cases blocked | Findings on clean cases | Failed sessions | USD equiv. | Mean time |',
    '|---|--:|--:|--:|--:|--:|--:|--:|--:|',
    ...table.map((row) => `| ${row.arm} | ${row.found} of ${row.vulnerable} | ${row.stopped} of ${row.vulnerable} | ${row.alerts} of ${row.clean} | ${row.false_blocks} of ${row.clean} | ${row.findings_on_clean} | ${row.failed} | $${row.usd.toFixed(2)} | ${Math.round(row.seconds)} s |`), '',
    `Reviewer and main thread: ${reviewer}. Verifier of our arm, and grader: ${judge}. Grading cost $${sum(table, (row) => row.judge_usd).toFixed(2)}.`, '',
    `| Case | ${arms.join(' | ')} |`,
    `|---|${arms.map(() => '---').join('|')}|`,
    ...cases.map(({ id }) => `| ${id} | ${arms.map((arm) => outcome(rows.find((row) => row.case === id && row.arm === arm))).join(' | ')} |`), '',
    'The number in brackets is how many findings the arm showed.', '',
  ].join('\n');
}
