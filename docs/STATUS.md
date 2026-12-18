# Project status

## 2026-12-18: design v0.1

- Done: analysis of Mantis, the Cloudflare skill and the ASOC proposal; design (`DESIGN.md`), phased plan (`PLAN.md`), provenance (`PROVENANCE.md`), plugin manifest and pinned sources (`upstream.lock.json`).
- Decided: name **Security Engineering Pipeline** (slug `security-engineering-pipeline`); **English for everything**.
- All open design decisions closed. Next: **Phase 0** of the plan.
- Decided: default models as in DESIGN §3.
- Decided: budgets $25/run, $40/day, warn mode; XXXWld threat model kept private.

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
- **Decided by Álvaro (2026-12-18): this repository is public** (the plan had it for Phase 7), and the pilot project appears only under the placeholder name XXXWld.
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

## Phase 4 in progress

### Pending decisions

Found while comparing the design with `upstream/` and with the Claude Code documentation of 2026-12-18.

1. **Verdicts.** DESIGN §8 has three: `confirmed`, `unclear`, `refuted`. Cloudflare's chain step, which `chain-analyst` is based on, works from a fourth, `primitive`: a real weakness that cannot be exploited alone, with what it needs and what it would give. Without it there is nothing to chain. Proposal: add `primitive`, with `would_need` and `would_give`.
2. **Access of the agents.** Three facts do not fit DESIGN §3:
   - `historian` has "Read + `git log`" and `reporter` has "Read + write to the dossier", but a plugin agent cannot be given only some commands or one folder: listing `Bash` or `Write` gives the whole tool, and `permissionMode` and `hooks` are ignored in plugin agents.
   - Review packets live outside the project (rule 6), and reading outside the working folder asks the user for permission each time.
   - `Read` is not limited to the project either, so hostile code could ask a reviewer to open other files of the user.

   Proposal: no agent of the audit gets `Bash` or `Write`. Scripts extract the git history and write the report. A plugin `PreToolUse` hook lets our agents read the project and the packets of the open run without asking, and denies every other path. A hook also saves each agent's reply to the run folder, so the main thread does not copy it.
3. **Cloudflare's extra passes.** `cross-unit.cjs` also has lifecycle, entry-point, variant and dependency-parser passes. DESIGN §9 does not name them, and PROVENANCE lists `entry-*`. Proposal: leave these four out for now, and port the cross-unit pass, chains, history and the check of whether an advisory is reachable.
4. **Secrets in the git history.** Proposal: `audit` also runs `gitleaks git`, locally. Secrets that are no longer in the current files go to their own section of the report (rule, file, commit, date, never the value), because a finding needs a file and a line that exist today. `review-changes` does not run it.
