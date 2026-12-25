# Project status

**The project is stopped since 2026-12-25.** The reason is at the end of this file and in `docs/pilot-report.md`.

## 2026-12-18: design v0.1

- Done: analysis of Mantis, the Cloudflare skill and the ASOC proposal; design (`DESIGN.md`), phased plan (`PLAN.md`), provenance (`PROVENANCE.md`), plugin manifest and pinned sources (`upstream.lock.json`).
- Decided: name **Security Engineering Pipeline** (slug `security-engineering-pipeline`); **English for everything**.
- All open design decisions closed. Next: **Phase 0** of the plan.
- Decided: default models as in DESIGN §3.
- Decided: budgets $25/run, $40/day, warn mode; the pilot's threat model kept private.

## 2026-12-18: Phase 0 done

**Done:** `LICENSE` and `NOTICE`; `scripts/vendor-upstream.mjs` with tests; plugin skeleton; `package.json` and test runner; CI workflow.

**Acceptance**

| Criterion | Result |
|---|---|
| `vendor-upstream.mjs` leaves both repos at the pinned commit | Met on Windows and Linux |
| `claude --plugin-dir .` loads the plugin without errors | Met (Claude Code 2.1.335): listed as enabled, no errors, 0 components as expected |
| Tests pass on Windows and Linux | Met locally: 6/6 on Windows (Node 18 and 24) and on Linux in Docker (Node 18 and 24) |
| One commit per task, pushed to `main` | Met |

CI passes: tests on Windows, Linux and macOS (Node 18 and 24), plus plugin validation (run 50295457280).

### Decisions

- **Decided by Álvaro (2026-12-18): the `security-lead` is the main thread, not a subagent.** The original design had a subagent ask the user for approval, but Claude Code removes `AskUserQuestion` from every subagent. The `audit`, `review-changes` and `incremental` skills carry its instructions, and the `Stop` hook logs its usage.
- **Decided by Álvaro (2026-12-18): this repository is public** (the plan had it for Phase 7), and the pilot project is not identified in it.
- **Decided by Álvaro (2026-12-18): `unit-reviewer`, `diff-reviewer` and `verifier` do not get the `Agent` tool,** on top of having no Bash and no edit tools, so they cannot start subagents of their own. The subagent documentation recommends this for reviewers that must stay read-only.

Both are reflected in DESIGN §3, §4, §6 and §10, PLAN Phase 4, PROVENANCE and rule 5 of `CLAUDE.md`. No design decision is pending.

### Notes for later phases (no conflict with the design)

- **Upstream check:** every Mantis and Cloudflare path in `PROVENANCE.md` exists at the pinned commits.
- **`claude plugin validate .`** passes with one warning: a root `CLAUDE.md` is not loaded as plugin context. That is intended (it holds development rules), so CI does not use `--strict`. Rules the agents need must go in their own prompts or in skills.
- **Phase 1:** the docs say transcripts are written asynchronously and may lag, so the ledger must handle a transcript that is still incomplete when `SubagentStop` fires. `SessionEnd` hooks share a 1.5 s default budget. The docs use plugin-scoped agent names (`security-engineering-pipeline:<agent>`) in matchers; confirm the exact `agent_type` value with a real run.
- **Phase 4:** `historian` needs `git log`, which would mean giving it Bash. Check whether Bash can be limited per subagent; otherwise have a script in `lib/` extract the history.
- **Phase 5:** the Cloudflare benchmark needs Python 3 and runs `claude -p` itself. It is a development tool, not part of the plugin.

## 2026-12-18: Phase 1 done

**Done:** transcript reader, prices and ledger (`lib/ledger/`); run marker (`lib/run-context.mjs`); `SubagentStop`, `Stop` and `SessionEnd` hooks; `usage` skill with CSV export; `checkBudget()`; tests.

**Acceptance**

| Criterion | Result |
|---|---|
| A test subagent started from the plugin writes a correct line | Met. Real run with Claude Code 2.1.335: tokens identical to Claude Code's own totals in all four categories, and the same USD |
| `usage` shows it | Met, run as `/security-engineering-pipeline:usage` |
| Tests pass | Met: 26/26 on Windows (Node 18 and 24) and Linux (Node 18) |
| Hook fields and transcript format checked in the documentation | Met, and confirmed against real transcripts |

**What the check found, and how it is handled**

- A response is written over several transcript lines that repeat the same usage. Each response id counts once; adding up every line would count it several times.
- A transcript can lag behind the hook, and a resumed subagent fires `SubagentStop` again. Each event logs only the responses not logged yet; the state is in `~/.security-engineering-pipeline/sessions/`.
- `agent_type` is the scoped name (`security-engineering-pipeline:<agent>`), as the matcher expects.
- The main thread counts from `run-context.mjs open` to the end of the turn in which `close` is called. Workflow skills must call both, passing `${CLAUDE_SESSION_ID}`.

**Limits:** usage from agents that are not part of the plugin is not logged. If the process is killed, its last responses may be missing. Regional (`us`) inference is priced at the global rate.

### Decisions

- **Decided by Álvaro (2026-12-18): the user's own `config.json` sets the budget ceiling,** and a reviewed repo can only lower it (DESIGN §6). No design decision is pending.

### Notes for Phase 2

- `lib/project-id.mjs` (Phase 2, task 1) already exists, because the log needs it. A git repository at the user's home folder is ignored, so it does not absorb the projects below it.
- A remote that uses an SSH host alias (`git@my-alias:owner/repo`) gets a different id from the same repo cloned through `github.com`.

## 2026-12-18: Phase 2 done

**Done:** budget ceiling; safe-read helpers (`lib/safe/`); dossier (`lib/dossier/`); finding schema and validator; baseline; findings register with stable ids; `setup` and `findings` skills; tests.

**Acceptance**

| Criterion | Result |
|---|---|
| `setup` on a test repo creates both halves of the dossier | Met, with the script the skill runs |
| An invalid finding is rejected with a clear message | Met: names each wrong field, and nothing is stored |
| Changing a file marks it as stale in the baseline | Met: only its unit becomes stale |
| Tests pass | Met on Windows (Node 18 and 24) and Linux (Node 18) |

Not verified: the questions that the `setup` skill asks need an interactive session, so that conversation has not been tried. The `findings` skill was tried in Claude Code.

**Limits**

- `setup` does not draft a threat model yet; that comes with the `threat-model` skill in Phase 4.
- Nothing writes a baseline yet: `audit` will (Phase 4).

### Notes for later phases

- **Phase 4:** pass `buildBaseline` only the units whose review succeeded. The verifier's result must be stored by a script; agents cannot set `verification`.
- **Phase 5:** the gate should read `accepted.json` from the base branch, or a pull request could accept its own findings.
- An agent can name a known finding in `previous` when it words it differently. It is believed only for the same file, and for an accepted finding only with the same category, so a new defect cannot hide behind it. A defect that moves to another file gets a new id.

## 2026-12-18: Phase 3 done

**Done:** launchers for gitleaks, Trivy and Semgrep and the SARIF normalizer (`lib/deterministic/`); port of Cloudflare's dependency check; install guide and scanner data download in `setup`; tests.

**Acceptance**

| Criterion | Result |
|---|---|
| A seeded secret is detected | Met on Windows with gitleaks 8.30.1 and Trivy 0.77.0: an AWS key and a GitHub token, with neither value in the output |
| The defects of the Mantis targets are detected | **Partly:** Semgrep 1.190.0 (`p/default`) finds the command injection in both files. No scanner finds the path traversal in `/view` |
| A vulnerable dependency is detected | Met: Trivy reports 9 known vulnerabilities of lodash 4.17.4, with the version that fixes each one |
| Nothing breaks if a tool is missing | Met: the run ends normally and says what was not checked |

Also checked with the real tools: `.gitleaks.toml`, `gitleaks:allow`, `nosemgrep`, `trivy.yaml` and `.trivyignore` in the reviewed project hide nothing, and a `.semgrepignore` does but is reported.

The register accepts the findings of the three tools, and recording the Trivy ones twice adds nothing new. CI passes on Windows, Linux and macOS with Node 18 and 24 (run 50334714366). The real scanners were tried on Windows only; CI uses stand-ins.

The Trivy database takes about 2 GB on disk. `setup` says so before asking for permission.

### Decisions

- **Decided by Álvaro (2026-12-18): the path traversal of the Mantis targets is left to the reviewing agents.** No scanner finds it, because it needs reasoning about where the file name comes from. Phase 3 closes without it, and Phase 4 does not close until `audit` finds every seeded defect.

Fixed from Phase 2: `setup` with `--no-repo-files` on a private repository failed unless `--threat-model private` was added too.

**Limits**

- gitleaks scans the current files, not the git history. A secret that was committed and later removed is not reported, and a finding needs a file and line that exist today.
- Semgrep skips test folders unless the project has its own `.semgrepignore`.
- Results in files that git ignores are counted, not reported.
- On Windows, two ported tests that need FIFOs and Unix permissions are skipped.
- Advisories from `scan-deps.cjs` are not findings yet: Phase 4 adds the check of whether the affected code is reachable.

### Notes for later phases

- **Phase 4:** decide whether to scan the git history for secrets. `audit` should call `scan.mjs run`, then `recordFindings` for each tool with `origin: deterministic:<tool>`. The messages of `scan-deps.cjs` name `cross-unit.cjs` and `UNIT-REVIEW.md`; adjust them when those are ported.
- Skills must not put a command with `--yes` in `allowed-tools`, so that Claude Code asks for permission too.

## 2026-12-19: Phase 4 done

### Decisions

Found while comparing the design with `upstream/` and with the Claude Code documentation of 2026-12-18. All four are in DESIGN §3, §7, §8 and §9.

- **Decided by Álvaro (2026-12-18): a fourth verdict, `primitive`:** a real weakness that cannot be exploited alone, with what it needs and what it would give. Cloudflare's chain step works from it.
- **Decided by Álvaro (2026-12-18): no agent of the audit gets `Bash` or `Write`.** A plugin agent cannot be given only `git log` or only one folder, and `permissionMode` and `hooks` are ignored in plugin agents. Scripts extract the git history and write the report. A `PreToolUse` hook lets our agents read the project and the files of the open run without asking, and denies every other path. A hook saves each agent's reply to the run folder.
- **Decided by Álvaro (2026-12-18): only the passes that the design names.** Ported: cross-unit, chains, history, and whether an advisory is reachable. Left for after the pilot: Cloudflare's lifecycle, entry-point, variant and dependency-parser passes.
- **Decided by Álvaro (2026-12-18): `audit` always looks for secrets in the git history** with `gitleaks git`, locally. Secrets that are no longer in the current files go to their own section of the report (rule, file, commit, date, never the value). `review-changes` does not do it.

### Built so far (tasks 1 to 5 of the plan)

- `agents/`: seven agents with Read, Grep and Glob only. `lib/access.mjs` (hook) limits them to the project and their own packet, and saves their replies.
- `lib/audit.mjs` with `lib/unit-review/`: units, packets, verification, cross-unit pass, chains, report, SARIF, baseline and learnings. A reply that breaks the contract gets one more attempt; after that it is a gap in the report.
- `lib/advise.mjs`: estimate with a range, and the budget check. The figures are assumptions until the usage log has three samples of a role.
- Skills `audit` and `threat-model`.
- Tests: 202 pass and 9 are skipped (they need Unix) on Windows. They simulate the agents, so they do not show how well real agents find defects: the runs below do.

### Runs with real agents (task 6, 2026-12-19)

`audit` ran twice on the three Mantis files (247 lines), each time from an empty dossier, in a separate `claude -p` session with the plugin loaded and after Álvaro approved the estimate. The copy had no comments that name the defects. No OSV query, no threat model.

**Acceptance** (second run)

| Criterion | Result |
|---|---|
| Finds every seeded defect | Met: path traversal and command injection `confirmed` in both copies; SQL injection and `eval` reported as `primitive`, because nothing calls those functions |
| Every finding goes through the `verifier` | Met: 11 findings, 11 verdicts (7 confirmed, 3 primitive, 1 refuted) |
| Report, SARIF and baseline | Met. The SARIF holds the 10 findings that were not refuted |
| Usage logged per agent | Met: 8 agents and the main thread |

| | Estimate | First run | Second run |
|---|--:|--:|--:|
| Agents | 7 (5 to 11) | 7 | 8 |
| Time | 37 min | 5 min | 6 min |
| Tokens, cache reads included | 7.8M | 1.7M | 2.0M |
| API-price equivalent | $5.07 | $1.31 | $1.52 |

The main thread takes about half of the cost.

**Decided by Álvaro (2026-12-19): a real defect in production code that nothing calls is a `primitive`, not `refuted`.** In the first run the SQL injection and the `eval` were `refuted`: only a short list at the end of the report named them, and the SARIF left them out. Tests, examples and development tools are still `refuted`.

Fixed after the first run and seen working in the second: the report showed absolute paths of the computer, and its summary took a fact for the owner for a gap.

**Limits**

- Two runs do not report the same: the first confirmed DNS rebinding and the second did not report it; the second reported log injection and the first did not. The seeded defects appeared in both.
- A finding that only a scanner reported keeps the scanner's text for attacker, impact and fix, and that text can be wrong: Semgrep proposes `shlex.escape()`, which does not exist. The verifier's reason says so, but the `Fix` line does not change.
- Two Semgrep rules on the same SQL statement give two findings, because their CWE numbers differ. The report joins them under "Same root cause".
- The estimate is far too high for a very small project. It uses measured usage once a role has three samples.
- Not tried: the questions of `setup`, `audit` and `threat-model` in an interactive session (`claude -p` has no question tool, so `audit` asked in text and waited), the `historian` and `threat-model` with real agents, a project with several units, and the audit on macOS and Linux.

### Notes for later phases

- **Phase 5:** GitHub cancels some macOS jobs of the CI. A red run with only cancelled jobs is not a failed test.
- **After the pilot:** Cloudflare's lifecycle, entry-point, variant and dependency-parser passes.

## 2026-12-19: Phase 5 done

### Decisions

- **Decided by Álvaro (2026-12-19): in `review-changes` the verifier lifts a block only with `refuted` or `primitive`.** Cloudflare advises against a second check when the gate blocks on `high`: they measured that the checker lowers the severity of real defects and about a quarter of the correct blocks are lost. DESIGN §9 sends every finding of medium severity or above to the verifier. So the verifier stays, and a lower severity or `unclear` is shown in the report without lifting the block.

### Built so far

- `review-changes`: `lib/diff-review/`, `lib/review-changes.mjs`, the `diff-reviewer` agent and the skill. It runs on the same driver as `audit`.
- The scanners read a temporary copy of the changed files, which gets an empty git repository of its own. Without it Semgrep looks for a repository above the folder, and it did not finish in five minutes when the home folder was one.
- `incremental`: `audit.mjs start --incremental` runs the steps of the audit on the units that the baseline marks as stale. The estimate counts only those.
- `ask`: `lib/ask.mjs` prints the threat model, the map and the findings for the files of the question. The main thread answers, with no agents and no editing tools, and the usage log counts it.
- Fixed while testing: on Windows a rename can fail for a moment when another program holds the file (seen once in the tests). Writes to the dossier now try again for about 2.5 seconds.
- Fixed after the CI of c140dc8: `ask` took the files for being outside the project when its folder was reached by a link or by a short Windows name.

- `scripts/bench/`: our own runner for Cloudflare's benchmark, approved by Álvaro on 2026-12-19 with a limit of $25. Theirs needs Linux and has no arm for this plugin.
- Fixed after the first review with real agents: the report did not say how many results each scanner gave, and the summary then said that there were none.

### Acceptance

| Criterion | Result |
|---|---|
| `review-changes` detects no less than the original skill | Met: 7 of 8 each. Ours blocks 5 of them and the original 3 |
| No more false positives on the `fix` and `benign` cases | Met by cases: 2 of 16 with a finding each, and none blocked. By findings, ours gave 3 and the original 2 |
| Each arm's cost is in the usage log | Met: commands `bench-control`, `bench-original`, `bench-ours` and `bench-judge` |

Table and limits: `docs/bench/2026-12-19-review-changes.md`. The sample is small (8 defects, one repetition), so it shows that ours is not clearly worse, not that it is better.

**Limits**

- `review-changes` costs 3.6 times as much as the original ($0.28 against $0.08 for each change) and takes about 2 minutes and 20 seconds against 21 seconds.
- `incremental` has not run with real agents: its tests simulate them. `review-changes` and `ask` have.
- The estimate is still too high until a role has three measured samples: it said 11 minutes and $0.66 for a change that took 2 minutes and $0.31.

Tests: 246 pass and 9 are skipped on Windows.

## 2026-12-19: Phase 6 started

### Decisions

- **Decided by Álvaro (2026-12-19): the pilot is a comparison.** Our `audit` and Cloudflare's audit read the same commit of one real project. Mantis comes later, and only if we pass. Why: in the benchmark we detected the same as Cloudflare's skill at 3.6 times its cost, and its skill already has a full audit, an incremental one, a threat model and a second check.
- **Decided by Álvaro (2026-12-19): the stop rule.** We go on only if our audit finds real defects that Cloudflare's does not see, or if he really uses the register for some weeks. If not, he uses Cloudflare's, and we keep at most the register, the scanners and the cost control.
- **Decided by Álvaro (2026-12-19): Phase 7 is on hold** until that decision.
- **Approved by Álvaro (2026-12-19), before any result exists: the criteria of the comparison** (`docs/PLAN.md`, Phase 6): what a real defect is, who judges it blind, and when each part of the stop rule is met. They do not change after the first audit starts.
- **Part of the same approval: a second run of Cloudflare's audit** if our exclusive defects pass the first step. One run finds about half of what several find, so exclusive defects from one run of each can be chance. That run still needs its own estimate and approval.
- **Approved by Álvaro (2026-12-20): the estimate and the conditions of both audits.** They start from 2026-12-24, when the subscription's weekly limit starts again: ours first, Cloudflare's in the next 5-hour window. Both leave out the same two folders, which do not ship. No OSV query and no download of dependency source in either, so neither checks for dependencies with known defects. No container: the code is the owner's own, and the agents run with limited permissions. Both audits are over the per-run and daily budgets (warn mode).
- **Decided by Álvaro (2026-12-20): the commit to audit** is the latest one of the pilot branch on the day of the first audit. The clone is updated once, right before it, and that commit is then fixed for both audits.

### Pending decisions

- **Checking only what would block in `review-changes`:** proposed, not started.
- **`audit` does not continue well after a usage limit** (found in the first real cut, 2026-12-23). Neither point is fixed yet, because the plugin does not change between the two audits:
  - The end of the session closes the run in the ledger. After `--resume`, `audit.mjs next` answers that no audit is open and asks for `start`, which would begin again.
  - An agent that the limit kills leaves its record without an end. The audit then waits for it forever, and `--failed` spends one of its two attempts, which can become a gap that is not real.

### Done

- **Local clone and `setup`** (tasks 1 and 2): the clone is outside this repository and is only read. The dossier is private.
- **Threat model, approved by Álvaro (2026-12-19)** and saved in the private dossier. It was the first run of the `threat-model` skill with a real agent: 1 agent, about 2 minutes, $0.54 equivalent. The agent's draft missed principals, one surface and the accepted risks that the project's own documents already record, and had two wrong paths that `status` reported. They were added by hand before the review. The owner answered the questions in one message.

- **Our audit of the pilot, complete (2026-12-23):** started that day on Álvaro's order. The clone was updated once and the commit is fixed for both audits; the new code was inside the surfaces of the threat model, which did not change. 65 of 65 units, 13 second checks, 5 chain agents, 1 report, no gaps. $47.65 equivalent, inside the estimate ($18.32 to $117.55, expected $43.11), with the work that was repeated after the cuts. About 44 minutes of work in 5 h 50 min of clock time.
- **Two usage limits cut it.** The 5-hour limit is the tight one on this plan: about $15 used up a whole window, and the audit needed three. It went on by hand from outside the plugin: the run was opened again in the ledger, and the records of the agents that were killed were moved aside. No packet, reply or result was edited. A normal user would have been stuck, and the report of the comparison must say so.
- **Cloudflare's audit is ready:** same commit, exclusions and threat model, the same models and effort. A script runs the steps in the order of its `UNIT-REVIEW.md`, with its own scripts, and continues after a usage limit. A rehearsal with a stand-in agent passed. Its isolation self-test failed at first, because the user's own Claude Code settings allow `Read` everywhere and its agents inherit them. With `--setting-sources local`, which our run also used, it passes.

- **Cloudflare's audit of the pilot, complete (2026-12-24):** its own final report says `complete`, with 65 of 65 units and no gaps. $74.52 equivalent, of which $4.13 is work of agents that a limit stopped; the cost of two more stopped agents is not known. About 80 minutes of agent work in 15 h 40 min of clock time, over four 5-hour windows and with the computer suspended for part of the night. It started on 2026-12-23 in what was left of the window of our audit, on Álvaro's order. The dependency check did not run, as approved for both.
- **Both results are sealed** (SHA-256 of each, kept with the private data).
- **The blind sheet is ready:** 91 findings, in one format, with random numbers. SHA-256 of the key, recorded before any judging: `302d3dae780749c34a4a94d9c74b6242ba11dc7610205fb30b4af60e2fb194c0`. A finding that holds only under a condition keeps that condition as part of its claim. The names of the scanners were taken out of the claims.
- **The blind judging is done (2026-12-24 and 25):** two judges for each of the 91 findings, and one agent that groups the same defects. Every finding has both verdicts, and the key and the sheet still match their SHA-256. About $31 of equivalent cost, plus one agent stopped by its time limit whose cost is unknown. One usage limit and a suspended computer delayed the last judge. One judge left out one finding of its batch: a new agent, with the same instructions and limits, judged only that one.
- **Judging closed by Álvaro (2026-12-25) without verdicts of his own:** he is not a security expert. This departs from the approved criteria, which gave him the last word on 21 defects. The report uses the verdicts of the two judges, with a strict and a wide count.
- **Report written: `docs/pilot-report.md`.** A tie on real defects (strict: 3 found by both, 1 only by ours, 1 only by Cloudflare's). Ours cost 36% less in this one run. **Part A of the stop rule is not met ("not shown")**; part B is open until 2027-01-22.

- **Decided by Álvaro (2026-12-25): the project stops.** The audits tied, and nothing left in the plan would find more defects. Not done, on purpose: the resume defects, the default budgets (task 7), `review-changes` checking only what would block, and Phase 7. For real use: Cloudflare's skill.

**Next:** nothing. The repository stays public as a record.
