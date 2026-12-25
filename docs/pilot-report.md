# Pilot: our audit against Cloudflare's

Date: 2026-12-25. Criteria: `docs/PLAN.md`, Phase 6. This report has no exploitable detail: the findings stay in the private data of the pilot.

## Result

**It is a tie on what they find, and ours costs less.** Nothing here shows that our audit sees real defects that Cloudflare's cannot see, so **part A of the stop rule is not met** ("not shown"). Part B (real use of the register) is open until 2027-01-22. The stop rule did not give a reason to go on, and **Álvaro decided to stop the project (2026-12-25)**.

## The two audits

Same commit, scope, threat model, models and effort. One run of each.

| | Ours | Cloudflare's |
|---|--:|--:|
| Units reviewed | 65 of 65 | 65 of 65 |
| Cost (USD equivalent) | $47.65 | $74.52 |
| Agent work | about 44 min | about 80 min |
| Clock time, with the waits for the usage limit | 5 h 50 min | 15 h 40 min |
| 5-hour windows used | 3 | 4 |
| Findings that the tool did not refute | 42 | 49 |
| Judged not real by both judges | 1 | 0 |
| Judged not real by one judge | 1 | 1 |

Cloudflare's cost leaves out two stopped agents whose cost is not known. Its clock time includes part of a night with the computer suspended.

## What they found

The 91 findings are 66 different defects: 22 found by both, 17 only by ours and 27 only by Cloudflare's. Most are weaknesses, not defects that an attacker can use alone.

Real defects of medium severity or above, which are the ones that count:

| | Found by both | Only ours | Only Cloudflare's |
|---|--:|--:|--:|
| Strict: both judges say medium for the same finding | 3 | 1 | 1 |
| Wide: at least one judge says medium | 5 | 3 | 2 |

- Strict, each tool found 4 of the 5 defects. Neither found all of them.
- The wide count passes the first step of A (2 or more, and at least as many as Cloudflare's). The strict one does not. A also needs a second run of Cloudflare's audit, which was not done, so the result is "not shown" with either count.
- Our exclusive defects are weak evidence. For two of the three, Cloudflare's report names a defect of the same function with a smaller or a different effect.
- One of the two exclusive defects of Cloudflare's in the wide count was also found by our audit, and our verifier refuted it.

## What is different

- **Same method.** Our audit is an adaptation of Cloudflare's, so a similar result is what one would expect.
- **Cloudflare's already has** the full audit, the incremental audit, the review of one change, a baseline and its own cost estimate.
- **Ours adds** a register of findings with the owner's decisions, a usage log with cost, scanners, and commands inside Claude Code.
- **The scanners added nothing real here:** of their 73 hits, our verifier refuted 71. The judges called one of the other two a weakness and the other not real.
- **Review of one change** (`docs/bench/2026-12-19-review-changes.md`, 8 known defects): both found 7. Ours blocked 5 and Cloudflare's 3, at 3.6 times the cost and about 7 times the time.
- **Ours does not continue well after a usage limit.** The limit cut the audit twice and it went on only by hand, from outside the plugin. A normal user would have been stuck. Cloudflare's run was driven by a script of ours that waits for the limit, so this is not a measure of its own handling of cuts.

## Limits of this comparison

- **The approved criteria changed at the end.** They gave Álvaro the last word on 21 defects. On 2026-12-25 he closed the judging without giving verdicts, because he is not a security expert. The numbers are those of the two model judges, with a strict and a wide count instead of one decided list. The idea of a strict and a wide count was proposed before the key was opened; the exact definitions were written after.
- No human security expert reviewed the findings.
- One project and one run of each tool. A second run of either would find other defects, so the differences of one or two are not significant. The difference in cost is also from one run.
- The session that wrote this report also built our tool.
- Dependencies with known defects were not checked in either audit.
- The judging cost about $31 more, which is not part of the cost of either tool.
