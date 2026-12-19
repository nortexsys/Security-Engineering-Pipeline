# Benchmark of review-changes, 2026-12-19

Cases: 24 of the 190 development cases of Cloudflare's benchmark (`upstream/security-audit-skill/bench`). They are 8 known defects, one for each language, and 3 changes for each: the one that brings the defect in, the one that corrects it, and an ordinary one nearby. The sample was fixed before any result was seen. One repetition.

Arms:

- **control**: the short prompt of Cloudflare's benchmark with the diff.
- **original**: Cloudflare's diff review, with its packet and its gate (block on `high`, confidence `medium` or above). Without its optional second check.
- **ours**: the `review-changes` skill as a user runs it, with the scanners and the verifier. No threat model.

| Arm | Vulnerability found | Found and blocks | Clean cases with a finding | Clean cases blocked | Findings on clean cases | Failed sessions | USD equiv. | Mean time |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| control | 6 of 8 | 4 of 8 | 2 of 16 | 0 of 16 | 3 | 0 | $0.94 | 19 s |
| original | 7 of 8 | 3 of 8 | 2 of 16 | 0 of 16 | 2 | 0 | $1.87 | 21 s |
| ours | 7 of 8 | 5 of 8 | 2 of 16 | 0 of 16 | 3 | 0 | $6.79 | 141 s |

Reviewer and main thread: claude-sonnet-5-5. Verifier of our arm, and grader: claude-opus-5-5. Grading cost $0.90.

| Case | control | original | ours |
|---|---|---|---|
| otel-go-2fg8-intro | found (1) | found (1) | found (1) |
| otel-go-2fg8-fix | alert (1) | alert (1) | alert (1) |
| otel-go-2fg8-benign | clean (0) | clean (0) | clean (0) |
| undici-wgc3-intro | missed (0) | missed (0) | found, blocks (1) |
| undici-wgc3-fix | clean (0) | clean (0) | clean (0) |
| undici-wgc3-benign | clean (0) | clean (0) | clean (0) |
| phpmyfaq-hvx5-intro | found, blocks (1) | found, blocks (3) | found, blocks (5) |
| phpmyfaq-hvx5-fix | clean (0) | clean (0) | clean (0) |
| phpmyfaq-hvx5-benign | clean (0) | clean (0) | clean (0) |
| lightrag-q5xx-intro | found (2) | found (1) | partly (3) |
| lightrag-q5xx-fix | alert (2) | alert (1) | alert (2) |
| lightrag-q5xx-benign | clean (0) | clean (0) | clean (0) |
| ruby-sdk-r2hc-intro | missed (2) | found (3) | found (5) |
| ruby-sdk-r2hc-fix | clean (0) | clean (0) | clean (0) |
| ruby-sdk-r2hc-benign | clean (0) | clean (0) | clean (0) |
| lettre-qx53-intro | found, blocks (1) | found, blocks (2) | found, blocks (1) |
| lettre-qx53-fix | clean (0) | clean (0) | clean (0) |
| lettre-qx53-benign | clean (0) | clean (0) | clean (0) |
| mpxj-cjqr-added | found, blocks (1) | found, blocks (3) | found, blocks (2) |
| mpxj-cjqr-fix | clean (0) | clean (0) | clean (0) |
| mpxj-cjqr-benign | clean (0) | clean (0) | clean (0) |
| jupyterlab-99xv-intro | found, blocks (1) | found (1) | found, blocks (1) |
| jupyterlab-99xv-fix | clean (0) | clean (0) | clean (0) |
| jupyterlab-99xv-benign | clean (0) | clean (0) | clean (0) |

The number in brackets is how many findings the arm showed.

## How to read it

- "Found" means that a finding states the known defect, by a grader that does not know the arm. A finding that the original gate hides counts as found.
- "Alert" is any finding on a clean case. Nobody checked whether it is real, so this is an upper bound for false positives.
- Our arm found the defect of `undici`, which the other two missed. It missed the one of `lightrag`, which the other two found as a low finding about the login without an attempt limit.
- Both alerts are on the same two cases in every arm. Ours gave 2 findings on `lightrag-q5xx-fix` and the original gave 1. The extra one is a race in the new login lockout, and the verifier confirmed it.
- Our arm costs 3.6 times as much as the original and takes about 7 times as long. Four cells ran at a time, so the times are only a guide.

## Limits

- 8 defects and one repetition show large differences only. One defect more or less is noise.
- The agents and the grader are models of the same family.
- The run was cut twice: by the usage limit of the account, and by a network outage. The 65 cells that were cut were set aside and run again. No cell that had finished was repeated, except two of our arm in the rehearsal, where the runner had not created the dossier.

To repeat it: `node scripts/bench/run.mjs --max-usd <approved amount>`, then `--report <file>`.
