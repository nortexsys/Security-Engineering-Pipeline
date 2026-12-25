# Work plan for Claude Code

Each phase ends with something that works and can be tested. **Do not start a phase until the acceptance criteria of the previous one are met.** At the end of each phase, update `docs/STATUS.md` (what was done, what is pending, what was decided).

References: `docs/DESIGN.md` (what and why), `docs/PROVENANCE.md` (where each piece comes from) and `upstream.lock.json` (pinned commits).

---

## Phase 0: Repository, sources and plugin skeleton

1. Initialize git. Create `LICENSE` (Apache-2.0) and `NOTICE`, with attribution to Google LLC (Mantis, Apache-2.0) and Cloudflare, Inc. (security-audit-skill, MIT, keeping its copyright notice).
2. Script `scripts/vendor-upstream.mjs`: clones both sources at the commits in `upstream.lock.json` into `upstream/` (git-ignored) and verifies the commit. This is the read-only reference; never edit it.
3. Plugin skeleton: `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `skills/`, `agents/`, `hooks/hooks.json`, `lib/` (dependency-free Node scripts), `tests/`.
4. `package.json` for development scripts only (`node --test`), **no runtime dependencies**.
5. Own CI (`.github/workflows/ci.yml`): Node tests, and `claude plugin validate .` if available.

**Acceptance:** `node scripts/vendor-upstream.mjs` leaves both repos at the pinned commit. `claude --plugin-dir .` loads the plugin without errors. The (empty) tests pass on Windows and Linux.

## Phase 1: Usage log (first, so everything after it is measured)

1. `lib/ledger/` that: reads Claude Code JSONL transcripts (sums `usage` per model: input, output, cache_creation, cache_read), computes the USD equivalent from `pricing.json`, and appends one line to `~/.security-engineering-pipeline/ledger/<date>.jsonl`.
2. `lib/run-context.mjs`: opens and closes the run marker (`run_id`, project, command).
3. `hooks/hooks.json`: `SubagentStop` (plugin agents only, filtered by `agent_type`) and `Stop` (main thread while a run is open). Paths use `${CLAUDE_PLUGIN_ROOT}`.
4. `usage` skill: table for today, 7 days and month by project, command and agent, plus `--export csv`.
5. Budgets in the config with the defaults of DESIGN §6 (`per_run_usd: 25`, `daily_usd: 40`, `mode: "warn"`), and a `checkBudget()` function for the `security-lead`.
6. Tests with sample transcripts, including corrupt lines, cache usage and multiple models.

**Acceptance:** starting a test subagent from the plugin writes a correct line to the log, `usage` shows it, and the tests pass. **Before closing the phase, check the current Claude Code documentation** for hook input fields and the transcript format.

## Phase 2: Dossier and finding contract

1. `lib/project-id.mjs`: stable id from the git remote.
2. `lib/dossier/`: create and read `.security/` (in the repo) and `~/.security-engineering-pipeline/projects/<id>/` (private). Configurable with `SEP_HOME`. Threat-model location per DESIGN §5 (`private` for public repos, `repo` for private repos, overridable).
3. `schemas/finding.schema.json`: based on CF `report-schema.json` + `review-schema.json`, plus the Mantis fields (see DESIGN §8).
4. Port the CF validators (`validate-findings.cjs` and its tests) to the new schema.
5. `lib/baseline.mjs`: per-file content hash, stable finding ids, stale-unit detection (CF `--baseline --stale-only` logic).
6. Skills `setup` (creates the dossier, detects the stack and tools, asks whether the repo is public) and `findings` (list and change status with a reason).

**Acceptance:** `setup` on a test repo creates both halves of the dossier. An invalid finding is rejected with a clear message. Changing a file marks it as stale in the baseline.

## Phase 3: Deterministic layer

1. `lib/deterministic/`: launchers for gitleaks, Trivy and Semgrep CE (free rules, `SEMGREP_SEND_METRICS=off`) that detect whether each tool is installed and produce SARIF.
2. SARIF → common finding normalizer (`origin: deterministic:<tool>`).
3. Port CF `deps/scan-deps.cjs` (OSV) **with a permission prompt** to the user first.
4. Install guide for the tools on Windows, macOS and Linux, inside `setup`.

**Acceptance:** on the Mantis vulnerable targets and a repo with a seeded secret, the seeded defects are detected, and nothing breaks if a tool is missing.

## Phase 4: The team and the full audit

1. Write the subagents in `agents/` (DESIGN §3), adapting the Mantis skills and the CF documents. Minimal tools per role; reviewers and verifier read-only, without Bash, edit tools or `Agent`, checked by a test. The `security-lead` is not a subagent.
2. Copy the CF attack catalogs into `skills/audit/references/` (with attribution), and `lib/attack-classes.mjs` (port of CF `attack-classes.cjs` and `framework-defaults.cjs`) to pick catalogs from each unit's files.
3. Port CF `advise.cjs` (estimate of agents, time and usage), using real data from the usage log when available.
4. Port CF `plan-units.cjs`, `merge-units.cjs`, `cross-unit.cjs` and `final-report.cjs`.
5. Skills `threat-model` and `audit`, with the full workflow (DESIGN §9) driven by the `security-lead` (the main thread, following the skill), which asks for approval before starting.
6. Smoke test on `upstream/mantis/reference/test_targets/`.

**Acceptance:** `audit` on the Mantis targets finds every seeded defect, every finding goes through the `verifier`, the report, SARIF and baseline are produced, and usage is logged per agent.

## Phase 5: Change review and incremental audit

1. Port CF `diff-review/build-packet.cjs`, `gate.cjs` and their tests.
2. `review-changes` skill: branch against base, uncommitted work, or a PR. The `pass` / `warn` / `block` verdict blocks only on new high or critical findings.
3. `incremental` skill.
4. `ask` skill (question mode using the dossier).
5. Run the CF benchmark (`bench/`, `dev` cases) with three arms: control, original CF, ours. Save results in `docs/bench/`.

**Acceptance:** on the bench, our `review-changes` detects no less than the original CF skill and raises no more false positives on the `fix`/`benign` cases. Each arm's cost is in the usage log.

## Phase 6: Pilot, a comparison that decides if the project goes on

Decided by Álvaro on 2026-12-19: the pilot does not ask whether `audit` works. It asks whether the project deserves to go on when Cloudflare's skill exists. Both tools audit the same commit of one real project. Mantis is compared later, and only if we pass: it needs WSL2 or Docker, and an API key.

### Tasks

1. Fix the stop rule and the criteria below. Álvaro approves them before any result exists.
2. `setup` on a local clone and a draft of the threat model, which Álvaro reviews. Both audits use that same file.
3. Show the estimate of both audits (agents, time, usage) and wait for Álvaro's approval.
4. Run the two audits apart. Neither sees the results of the other.
5. Judge the findings blind, compare, and write `docs/pilot-report.md`: real defects found by both and by only one, false positives, cost and time. **No exploitable detail.**
6. Say what the stop rule says, also when it says stop. Álvaro decides.
7. Recalibrate the default budgets with the real numbers.

The project is only read: no changes, commits or pushes. The details of both audits stay outside both repositories, in `~/.security-engineering-pipeline`.

### Stop rule (decided by Álvaro, 2026-12-19)

We go on only if one of these is true:

- **A.** Our audit finds real defects that Cloudflare's does not see.
- **B.** Álvaro really uses the register and the follow-up of findings for some weeks.

If neither is true, Álvaro uses Cloudflare's skill, and we keep at most a thin layer: register, scanners and cost control.

**Outcome (2026-12-25):** A is not met ("not shown"), B is open until 2027-01-22. Álvaro closed the judging without his own verdicts, which departs from point 4 of "Who judges". See `docs/pilot-report.md`.

**Decision (Álvaro, 2026-12-25): stop.** Phase 7, the proposal below and the recalibration of the budgets are not done.

### Criteria (approved by Álvaro, 2026-12-19)

Nothing here changes after the first audit starts.

**The two runs**

- Cloudflare's is its default full audit (`UNIT-REVIEW.md`) at the commit in `upstream.lock.json`, with every step that its `advise.cjs` lists. Its six-phase audit is left out because it can execute code of the project.
- Same commit, scope, exclusions and threat model. The same models for the same work: Sonnet for the reviewers and Opus for the checks and the chains, at effort `high`. The comparison is then between workflows, not between models.
- One run of each. No OSV query in either one, unless Álvaro allows it for both.
- Each tool runs as its user would run it, so ours includes its scanners and its search of the git history.
- No change to our plugin between the two runs. An audit that is cut is resumed; an incomplete audit gives no verdict.

**What a real defect is.** All of these are true at the audited commit:

1. It is in code or configuration that is deployed or shipped, not in tests, examples or development tools.
2. There is an attacker that the threat model does not trust for that result, and an input that they control.
3. The path from that input to the effect can be followed in the code, file by file, with no step assumed.
4. The control is missing or wrong, and no other control on the path covers it.
5. The result harms an asset of the threat model, and the threat model does not list it as an accepted risk.

A secret counts if it is or was in the repository and Álvaro confirms that it has not been revoked. A vulnerable dependency counts only if the project reaches the vulnerable code.

**Verdicts:** `real` (with a severity given by the judge), `weakness` (true, but not exploitable alone, or only hardening), `not real`, `cannot tell`. Only `not real` is a false positive. Only `real` of severity medium or above counts for the stop rule.

**Who judges, and how they do not know the tool**

1. Every finding in either final report is judged, except those that the tool itself refuted. A script copies only the place, the claim, the attacker, the path and the impact to one format, gives random numbers and shuffles them. It leaves out the tool, the severity, the verdict, the proposed fix and the original id. The key that links numbers to tools is stored apart, and its SHA-256 is recorded before judging starts.
2. Two fresh read-only agents judge each finding on their own against the code and these criteria. They are told neither that two tools exist nor what the other one said.
3. Another fresh agent, without the key, groups the findings that are one defect: the same missing control in the same place, so that one fix closes both.
4. Álvaro has the last word, still without the key, on each disagreement, each `cannot tell`, and each defect that either judge calls `real` at medium or above. The session that prepares the sheet knows the key, so it gives no opinion on them.
5. Only then is the key opened.

**When a defect is exclusive.** The other tool does not name it as a finding, a primitive, an unclear item or an open lead of its final report. One that the other tool refuted counts as not seen, and the report says so. The same rule applies to both tools.

**When A is true.** One run of Cloudflare's audit finds about half of what several runs find together, by its own documentation. Two identical tools would therefore also show exclusive defects. So A needs both steps:

1. We have at least 2 exclusive real defects of medium or above, or 1 of high or critical; and at least as many exclusive ones as Cloudflare's.
2. If step 1 is met, Cloudflare's audit runs a second time, with its own estimate and approval. At least one of the defects that met step 1 is still not seen. Without this second run, the result of A is "not shown".

**When B is true.** In the 28 days after the report, the history of the register shows decisions by Álvaro with a reason (fixed, accepted risk or false positive) on at least 5 findings and in at least 3 different weeks. Changes made by a test or by an agent on its own do not count. Until that date B is "open", not met.

**Acceptance:** both audits are complete, the report has the comparison and the verdict of the stop rule, and Álvaro decides.

### Proposal, not approved: check only what would block

`review-changes` would send to the `verifier` only the findings that would block, and the benchmark would be measured again. In the benchmark of 2026-12-19 the verifier changed no blocking decision in 24 changes and took 38% of the recorded cost of our arm.

## Phase 7 (NOT DONE: the project stopped after Phase 6): Patches, CI and release

- `patch` skill (separate branch, never the main branch, never without review).
- Advisory (non-blocking) GitHub Action for `review-changes` on PRs.
- Deterministic MCP server inspired by Mantis's (optional).
- README, install guide via marketplace (`/plugin marketplace add <owner>/<repo>`), examples, and public release of the repo.
