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

## Phase 6: Pilot on XXXWld

1. `setup` on a local clone of the XXXWld repo (address and branch given by Álvaro). Private dossier outside the repo, threat model included (public repo). **No commits or pushes to XXXWld.**
2. Draft the threat model for Álvaro to review (DESIGN §12).
3. Full `audit`, with an up-front estimate and Álvaro's approval.
4. `review-changes` on the latest real commits.
5. Pilot report in `docs/pilot-xxxwld.md`: findings by severity, false-positive rate after verification, time, tokens and USD equivalent. **No exploitable detail, because the XXXWld repo is public.** The details stay in the private dossier.
6. Recalibrate the default budgets with the real numbers.

**Acceptance:** Álvaro reviews the report and decides which findings to fix.

## Phase 7 (after the pilot): Patches, CI and release

- `patch` skill (separate branch, never the main branch, never without review).
- Advisory (non-blocking) GitHub Action for `review-changes` on PRs.
- Deterministic MCP server inspired by Mantis's (optional).
- README, install guide via marketplace (`/plugin marketplace add <owner>/<repo>`), examples, and public release of the repo.
