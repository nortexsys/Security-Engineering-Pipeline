# Project status

## 2026-12-18: design v0.1

- Done: analysis of Mantis, the Cloudflare skill and the ASOC proposal; design (`DESIGN.md`), phased plan (`PLAN.md`), provenance (`PROVENANCE.md`), plugin manifest and pinned sources (`upstream.lock.json`).
- Decided: name **Security Engineering Pipeline** (slug `security-engineering-pipeline`); **English for everything**.
- All open design decisions closed. Next: **Phase 0** of the plan.
- Decided: default models as in DESIGN §3.
- Decided: budgets $25/run, $40/day, warn mode; the pilot's threat model kept private.

## 2026-12-18: Phase 0 built locally, push blocked

**Done:** `LICENSE` and `NOTICE`; `scripts/vendor-upstream.mjs` with tests; plugin skeleton; `package.json` and test runner; CI workflow.

**Acceptance**

| Criterion | Result |
|---|---|
| `vendor-upstream.mjs` leaves both repos at the pinned commit | Met on Windows and Linux |
| `claude --plugin-dir .` loads the plugin without errors | Met (Claude Code 2.1.335): listed as enabled, no errors, 0 components as expected |
| Tests pass on Windows and Linux | Met locally: 6/6 on Windows (Node 18 and 24) and on Linux in Docker (Node 18 and 24) |
| One commit per task, pushed to `main` | **Not met:** commits are local only (see below) |

Not verified: the CI workflow has never run, and macOS is untested.

**Blocked: push.** GitHub answers "Repository not found" for `nortexsys/Security-Engineering-Pipeline` with the account signed in on this machine (`aguillensp-sudo`). Either the repo does not exist yet, or that account has not been given access to it.

### Decisions

- **Decided by Álvaro (2026-12-18): the `security-lead` is the main thread, not a subagent.** The original design had a subagent ask the user for approval, but Claude Code removes `AskUserQuestion` from every subagent. The `audit`, `review-changes` and `incremental` skills carry its instructions, and the `Stop` hook logs its usage.
- **Decided by Álvaro (2026-12-18): `unit-reviewer`, `diff-reviewer` and `verifier` do not get the `Agent` tool,** on top of having no Bash and no edit tools, so they cannot start subagents of their own. The subagent documentation recommends this for reviewers that must stay read-only.

Both are reflected in DESIGN §3, §4, §6 and §10, PLAN Phase 4, PROVENANCE and rule 5 of `CLAUDE.md`. No design decision is pending.

### Notes for later phases (no conflict with the design)

- **Upstream check:** every Mantis and Cloudflare path in `PROVENANCE.md` exists at the pinned commits.
- **`claude plugin validate .`** passes with one warning: a root `CLAUDE.md` is not loaded as plugin context. That is intended (it holds development rules), so CI does not use `--strict`. Rules the agents need must go in their own prompts or in skills.
- **Phase 1:** the docs say transcripts are written asynchronously and may lag, so the ledger must handle a transcript that is still incomplete when `SubagentStop` fires. `SessionEnd` hooks share a 1.5 s default budget. The docs use plugin-scoped agent names (`security-engineering-pipeline:<agent>`) in matchers; confirm the exact `agent_type` value with a real run.
- **Phase 4:** `historian` needs `git log`, which would mean giving it Bash. Check whether Bash can be limited per subagent; otherwise have a script in `lib/` extract the history.
- **Phase 5:** the Cloudflare benchmark needs Python 3 and runs `claude -p` itself. It is a development tool, not part of the plugin.
