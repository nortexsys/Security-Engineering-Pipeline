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

## 2026-12-18: Phase 2 started

**Done:** budget ceiling, with tests. Cloudflare's schemas, validator, baseline logic and safe-read helpers, and the Mantis finding fields, have been read. The original helper and validator tests pass on Windows (80 passed, 32 skipped, 0 failed).

**Not started:** dossier, finding schema, validator port, baseline, and the `setup` and `findings` skills. The acceptance criteria have not been checked.

**Working notes (proposals, nothing built)**

- Port `safe-open`, `safe-git` and `target-files` to `lib/safe/` first: the dossier and the baseline read files from a repo that may hold hostile symlinks or git configuration. Some of their tests use scripts that are ported in later phases.
- Cloudflare's finding id is `F-` plus 10 hex digits of the SHA-256 of file, category and lower-case title; a reviewer can also return the previous id (`previous`). A unit is current when every file has the same git blob hash and the threat model has not changed.
- Agents must not be able to set `id`, `status` or `origin`; scripts assign them.
- The data folder needs its own `.gitignore` (`*`): on a machine whose home folder is a git repository, the private dossier could otherwise be committed.
- The pilot must add nothing to its repo (DESIGN §12), so `setup` needs a way to keep `config.json` and `accepted.json` in the private half.
- Phase 5: the gate should read `accepted.json` from the base branch, or a pull request could accept its own findings.
