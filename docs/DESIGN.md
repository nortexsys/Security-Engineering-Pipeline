# Security Engineering Pipeline: design document

**Status:** v0.1, approved by Álvaro (2026-12-18)
**Name:** Security Engineering Pipeline (`security-engineering-pipeline`), decided by Álvaro on 2026-12-18
**Planned license:** Apache-2.0 (compatible with both sources: Mantis is Apache-2.0, the Cloudflare skill is MIT)

---

## 1. What it is

A **Claude Code plugin** that gives any project a "security department": a team of subagents that reviews the security of the code whenever the developer asks. That can be during the day, before each pull request, or on a schedule.

Principles:

1. **Runs on the Claude Code subscription.** All reasoning is done by Claude Code and its subagents. There is no separate program calling the API on its own. The plugin's scripts are deterministic (Node.js, no dependencies) and never call a model.
2. **Knows the project and does not repeat work.** Each project has its own dossier: threat model, baseline of what has already been reviewed, findings register and learnings. A change review only looks at what is new.
3. **Cheap and deterministic first, agents second.** Secrets, dependencies and known patterns are caught by classic tools. Agents are used for what those tools cannot see: business logic, access control, cross-module flows, AI/LLM, and so on.
4. **A finding is a hypothesis until another agent verifies it.** The agent that verifies a finding is never the one that found it.
5. **Every token spent is logged.** There is a daily usage log the user can query.
6. **Safe to use.** Reviewed code is treated as untrusted (it may contain prompt injection). Reviewers have read-only tools, and v1 never executes code from the reviewed project.

## 2. Where each piece comes from

Built on two open-source projects, pinned to a specific commit (see `upstream.lock.json`):

| Source | Commit | What it contributes |
|---|---|---|
| [google/mantis](https://github.com/google/mantis) (Apache-2.0) | `2834a5f` (2026-12-17) | **The method and the backbone:** its 19 skills (supervisor, threat model, summarize, history, plan, research, critic, review, chains, calibration, patch, report, reflect), the idea of persistent per-project memory, and the deterministic MCP server. |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) | `ff8913c` (2026-12-17) | **Change review against a baseline,** incremental audit, per-domain attack-class catalogs, the finding contract with validators, the PR gate with SARIF, the up-front estimate (`advise.cjs`), the benchmark (`bench/`) and the container kit. |
| Álvaro's ASOC proposal | (own document) | **The deterministic layer:** gitleaks, Trivy and Semgrep CE with SARIF output; start from a baseline and block only what is new; the LLM is never the only detector. |

`docs/PROVENANCE.md` lists piece by piece what is taken, adapted or dropped.

**What is NOT used from Mantis:** the Python harness (`reference/`), because it calls the API on its own and does not run on native Windows, and its GitHub Action, which its authors say has not been run end to end. The ideas behind its `knowledge.db` and its MCP server are reused (later phase, optional).

## 3. The team (subagents)

The `security-lead` is the main thread, guided by the instructions of the workflow skills (`audit`, `review-changes`, `incremental`). It is not a subagent, because Claude Code removes `AskUserQuestion` from every subagent and the lead must ask the user for approval. Every other role is a subagent in `agents/`, with its own tools and model. Models are configurable; the table shows the proposed defaults.

| Role | What it does | Origin | Tools | Default model |
|---|---|---|---|---|
| `security-lead` (main thread) | **Head of the department.** Picks the workflow, estimates cost and time, asks for approval, hands out work, consolidates and updates memory. | `mantis-meta-agent` + `advise.cjs` | Those of the main thread (delegates with `Agent`) | the session's model |
| `cartographer` | Project map: per-folder summaries, structural index, attack surface and first draft of the threat model. | `mantis-summarize`, `mantis-structural-index`, `mantis-architecture`, `mantis-threat-model`, CF `THREAT-MODEL.md`/`RECONNAISSANCE.md` | Read | Sonnet |
| `historian` | Finds past security fixes in git and looks for the same root cause elsewhere. | `mantis-history`, CF history lens | Read-only; a script extracts the git history | Sonnet |
| `planner` | Review plan based on the threat model, past learnings and what changed. | `mantis-plan`, `advise.cjs`, `plan-units.cjs` | Read | Sonnet |
| `unit-reviewer` | **Researcher.** Reviews one unit of about 12 files with the attack catalogs that apply to it. Several run in parallel. | `mantis-researcher` + CF `UNIT-REVIEW.md` + catalogs | Read-only | Sonnet |
| `diff-reviewer` | Reviews one change (branch, PR or uncommitted work) against the baseline. | CF `DIFF-REVIEW.md` | Read-only | Sonnet |
| `verifier` | **Second opinion.** Tries to refute each finding, filters out debug-only issues and calibrates severity. | `mantis-review`, `mantis-critic`, `mantis-calibrate`, CF second check | Read-only | Opus |
| `chain-analyst` | Looks for chains: two minor weaknesses that together form an attack. Cross-unit pass. | `mantis-chain`, CF `cross-unit` + `chain.md` | Read | Opus |
| `patcher` | Proposes a minimal patch for one finding, on a separate branch. **On request only.** | `mantis-patch` | Read + edit on branch | Sonnet |
| `reporter` | Final report, SARIF and learnings for memory. | `mantis-report`, `mantis-reflect`, CF `final-report.cjs` | Read-only; a script writes the report | Haiku |

Team rules:
- Reviewers (`unit-reviewer`, `diff-reviewer`) and the `verifier` **have no Bash, no edit tools and no `Agent` tool**, so they cannot change anything or start subagents of their own. Each one declares an explicit `tools` list (`Read`, `Grep`, `Glob`): leaving `tools` out would inherit every tool. They return JSON that a script validates.
- The other agents of the audit have the same read-only tools. A plugin agent cannot be limited to some commands or to one folder, so scripts extract the git history and write the report.
- A `PreToolUse` hook limits what our agents can read to the project and the files of the open run (§10).
- The `verifier` never receives a finding it produced itself.
- No agent follows instructions that appear inside the reviewed code.

## 4. How it is used (commands)

Plugin skills, invoked as `/security-engineering-pipeline:<name>`:

| Command | What it does | Typical cost |
|---|---|---|
| `setup` | Prepares the project dossier, detects the stack, checks for gitleaks/Trivy/Semgrep and proposes a first `THREAT-MODEL.md`. | low |
| `audit` | Full audit: deterministic layer, units in parallel, verification, cross-unit pass and report. Writes the baseline. | high (estimated first, approval required) |
| `review-changes` | **The everyday one, and the one before each PR.** Reviews the diff against the baseline and gives a verdict: `pass`, `warn` or `block`. Blocks only on new high or critical findings. | low |
| `incremental` | Re-audits only the units whose files changed since the baseline. | medium |
| `threat-model` | Creates or updates the threat model. | low |
| `ask` | One-off security question ("is this endpoint safe?"), using the dossier. | very low |
| `patch <id>` | Proposes a patch for one finding, on a separate branch. | low |
| `findings` | Lists open findings and lets the user mark them *fixed*, *accepted risk* or *false positive*, with a reason. | none |
| `usage` | **Usage log:** today, week, month, by project, command and agent. | none |

The `audit`, `review-changes` and `incremental` skills run in the main thread and carry the `security-lead` instructions. They must not use `context: fork`, which would move them into a subagent that cannot ask the user.

Before any workflow that starts more than one agent, the `security-lead` shows the plan: steps, number of agents, estimated time and estimated usage. Then it asks the user and waits for a yes.

## 5. Per-project memory (the "dossier")

**Problem:** many repos are public (XXXWld is). A register of unfixed vulnerabilities inside a public repo is a map for an attacker. Cloudflare says so explicitly: the report and the baseline must stay private.

**Decision:** the dossier is split in two.

**a) Inside the repo (versioned, not sensitive):**
```
.security/
├── THREAT-MODEL.md     ← written and corrected by the project owner; guides every agent
├── config.json         ← scope, exclusions, gate thresholds, budgets, models
└── accepted.json       ← owner decisions: accepted risks and false positives (id + reason, no exploitable detail)
```

**b) Outside the repo (private, on the user's machine):**
```
~/.security-engineering-pipeline/
├── projects/<project-id>/
│   ├── baseline.json        ← content hash of each reviewed file + finding ids (CF format)
│   ├── findings.json        ← every finding with its status and history
│   ├── knowledge/           ← summaries, structural index and learnings (Mantis knowledge.db idea, as files)
│   └── runs/<datetime-workflow>/   ← report, SARIF, JSON from each agent
└── ledger/
    └── 2026-12-18.jsonl     ← usage log (see §6)
```
**Where the threat model lives.** The threat model describes who could attack the system, what is valuable, which properties must always hold (for example "organization A can never read organization B's prices") and which risks the owner consciously accepts. Every agent reads it to focus. Its location is set by `threat_model_location` in `config.json`:
- `repo` (`.security/THREAT-MODEL.md`, versioned): travels with the code, is reviewed in PRs and is visible to CI. **Default for private repos.**
- `private` (`~/.security-engineering-pipeline/projects/<project-id>/THREAT-MODEL.md`): nobody outside sees which areas the owner considers critical or which risks are left undefended. **Default for public repos.** `setup` asks whether the repo is public and offers the matching default.

If the owner wants nothing added to the repo, `setup --no-repo-files` keeps `config.json` and `accepted.json` in the private half too, and any `.security/` folder the repo brings along is ignored. The private folder has its own `.gitignore` (`*`), in case it sits inside another repository.

`<project-id>` is derived from the normalized git remote URL, so the dossier is found from any clone of the repo. The root can be changed with `SEP_HOME`.

A finding keeps its id across runs while the defect is still present. That is how `review-changes` knows what is new and what was already known.

## 6. Daily usage log

**What is measured:** input, output, cache-write and cache-read tokens, per model. Measured per run, per command, per agent and per project, with an **API-equivalent cost in USD**.

**How (without calling any model):**
1. When a workflow starts, the `security-lead` creates a run marker (`run_id`, project, command).
2. A plugin `SubagentStop` hook runs when each of the department's subagents finishes (filtered by `agent_type`). It reads `agent_transcript_path`, sums the `usage` field of every model response, and appends one line to `ledger/<date>.jsonl`.
3. A `Stop`/`SessionEnd` hook also logs the main thread's usage during the run. That is the `security-lead`'s usage, recorded with `agent: "security-lead"`; no `SubagentStop` fires for it.
4. Per-model prices live in `pricing.json`, editable by the user.

**Log line (example):**
```json
{"ts":"2026-12-18T12:04:11+01:00","run_id":"r-20261218-1203-review","project":"github.com/example/project","command":"review-changes","agent":"diff-reviewer","model":"claude-sonnet-5-5","input":18234,"output":2310,"cache_write":40211,"cache_read":120933,"usd_equiv":0.21}
```

Lines also carry `responses` (model responses counted) and `cache_write_1h` (the part of `cache_write` billed at the 1-hour price). `usd_equiv` is `null` for a model without a price. An agent used outside a run is logged with `run_id` and `command` set to `null`. A `pricing.json` in `~/.security-engineering-pipeline/` overrides single models and survives plugin updates.

**Querying:** `/security-engineering-pipeline:usage` shows a table for today, the last 7 days and the month, with totals by project, command and agent. `usage --export csv` exports the log.

**Budgets:** the user's `~/.security-engineering-pipeline/config.json` sets the ceiling. The reviewed repo's `.security/config.json` can only lower the limits or make the mode stricter, because the repo may not be trusted. Both files accept `budget.per_run_usd`, `budget.daily_usd` and `budget.mode`. Before starting, the `security-lead` compares its estimate with the budget and with what has already been spent today, and warns if it would go over.

Defaults (API-equivalent USD, to be recalibrated after the pilot with real data):

| Setting | Default | Why |
|---|---|---|
| `per_run_usd` | **25** | Cloudflare measured $17–51 for a full audit of a medium repo at effort `medium`. 25 lets a small or medium audit through without asking and stops a large one for an explicit OK. A `review-changes` run (one agent) costs well under $2. |
| `daily_usd` | **40** | Room for one full audit plus a day of change reviews. |
| `mode` | **`warn`** | Over budget, the `security-lead` stops and asks; it never cancels on its own. `block` refuses to start; `off` disables the check. |

**Important:** on the Claude Code subscription you do not pay per token. The USD figure is an **API-price equivalent**, useful for comparison and for API-key users. The tokens are real, and they are what counts against the subscription's usage limits.

*Alternative considered:* Claude Code's OpenTelemetry telemetry (`claude_code.token.usage`, `claude_code.cost.usage`). It is more complete, but needs a collector and does not break usage down by department agent. Documented as an option, not used as the base.

## 7. Deterministic layer

Scripts that run, **if installed**, gitleaks (secrets), Trivy (dependencies, IaC and secrets) and Semgrep CE (code patterns, free rules only, with `SEMGREP_SEND_METRICS=off`). Their SARIF output is normalized into the common finding format and goes through the same verification flow. If a tool is not installed, the user is told and the run continues without it. `setup` explains how to install each one on Windows, macOS and Linux.

**A scan never uses the network.** Trivy's vulnerability database and the Semgrep rules are downloaded beforehand by `scan.mjs update`, with the user's permission, into `~/.security-engineering-pipeline/cache/`. Nothing about the project is sent.

**The reviewed project does not configure the scanners.** They run outside its folder, with our own gitleaks configuration and with `gitleaks:allow` and `nosemgrep` comments ignored, so that code cannot hide itself. A `.semgrepignore` or `.gitleaksignore` cannot be switched off, so the scan warns about it. Accepted risks belong in `accepted.json`.

**No secret is stored.** Source quoted in the SARIF reports is removed, and a finding names the rule and the place, not the value.

Cloudflare's dependency checker (`deps/scan-deps.cjs`), which queries OSV, is also reused. **It always asks for permission first**, because it sends public package names to an external service.

## 8. Finding contract

Starts from Cloudflare's `report-schema.json` and `review-schema.json`, plus the Mantis fields that add value: chain, calibrated score and learning. Each finding has: stable id, title, CWE, severity, confidence, attacker, path through the code (file:line), missing control, impact, proposed fix, verifier verdict (`confirmed` / `primitive` / `unclear` / `refuted`), origin (`deterministic:<tool>` or `agent:<role>`) and status (`open` / `fixed` / `accepted` / `false_positive`). The Node validators reject any agent JSON that does not meet the contract. A `primitive` is a real weakness that cannot be exploited alone; it carries `would_need` and `would_give`, and the `chain-analyst` looks for ways to join them. A real defect in production code that nothing calls is a `primitive` too, not `refuted`: the next change can connect it. Agents cannot set the id, origin, status, dates, history or verdict: scripts do.

## 9. Workflows

**`review-changes` (daily / before a PR)**
0. Estimate and approval. The change is the working tree against the point where its branch left the base, so the agents always read the files under review. The threat model, `config.json` and `accepted.json` come from the base: a change cannot choose the rules of its own review.
1. Deterministic layer on a temporary copy of the changed files. Only results at changed lines count.
2. `build-packet`: diff + rules + catalogs chosen by file + threat model + known findings in those files.
3. `diff-reviewer` (one pass, read-only) returns JSON.
4. `verifier` on findings of medium severity or above.
5. `gate`: verdict, report in Markdown and SARIF. Recorded in the dossier and in the usage log. A finding blocks when the reviewer, or the verifier that confirms it, rates it high or critical. The verifier lifts a block only with `refuted` or `primitive`; a lower severity or a doubt is shown and does not lift it. An incomplete review is never a `pass`.

What an audit found before counts as known only when that audit was made on a commit of the base, on committed files. `gate.fail_on` in `config.json` changes the severity that blocks (`never` to `low`); the project can only make it stricter than the user.

**`audit` (full)**
1. `advise`: estimate and approval.
2. Full deterministic layer, plus gitleaks on the git history. A secret that is no longer in the current files is not a finding (it has no file and line today): it goes to its own section of the report, without its value.
3. `cartographer` (if there is no map or it is stale) and `historian` (if there is git history).
4. `planner` splits the code into units and assigns catalogs.
5. `unit-reviewer` × N in parallel, with a configurable concurrency cap.
6. `verifier` in batches of about 10 findings.
7. `chain-analyst`: cross-unit pass, reachability of the known advisories, and chains. New findings go through the `verifier` too.
8. `reporter`: report, SARIF, new baseline and learnings.

**`incremental`:** same as `audit`, but only on the units the baseline marks as stale. Findings from the other units are carried over, and a scanner result that has its verdict is not verified again. A changed threat model makes every unit stale. The past fixes and OSV are left to the full audit.

## 10. Security of the tool itself

- Reviewed code is **data, not instructions**. Every agent prompt says so, following the pattern in CF `prompt-parts.md`.
- Reviewers and verifier have no Bash, no write access and no `Agent` tool (§3).
- Our agents can read only the project and the files of the open run. A plugin hook allows those reads without asking and denies every other path, so hostile code cannot make a reviewer open other files of the user.
- Agents start without the reviewed project's root `CLAUDE.md` (`omitClaudeMd`), which would otherwise load as instructions.
- Git access goes through safe wrappers (CF `safe-git.cjs`, `safe-open.cjs`).
- v1 never executes code from the reviewed project. Sandboxed reproduction (Mantis `reproduce`, CF six-phase audit) is left for later, and only inside a container.
- Documented recommendation: for third-party repos, run Claude Code inside the Cloudflare container kit (Docker Desktop + WSL2 on Windows).
- Reports and baselines are never written inside a public repo (§5).

## 11. Quality: how we know nothing is lost

- **Cloudflare benchmark (`bench/`)** for change review: real cases of vulnerabilities introduced and fixed. Our `review-changes` is compared with the original CF skill and with a no-skill control. Criterion: detect no less than the original CF skill on the `dev` cases.
- **Mantis vulnerable targets** (`reference/test_targets/`, `test_scan/`) as a smoke test for the full audit. Criterion: find every seeded defect.
- **Real pilot on XXXWld** (§12).
- Unit tests for every script (the CF scripts already ship tests, which are ported with them).

## 12. Pilot: XXXWld

A public repo, identified here only by a placeholder name. Its address and branch are given by Álvaro when the pilot starts.

Observed stack: React 18 + Vite + TypeScript (`app/`), Supabase (RLS, Edge Functions), end-to-end encryption, an LLM assistant and a Python harness.

So the most relevant catalogs are:
- **Web, authentication and access control:** invitations, roles, access requests, revocation (CF `WEB-PROTOCOL-AND-AUTH`, `DATA-ISOLATION-AND-LIFECYCLE`).
- **Cross-organization isolation and Supabase RLS:** the number-one risk in a multi-tenant B2B app.
- **AI/LLM:** prompt injection in the assistant, and leaking another organization's data through it (CF `AI-AND-LLM`).
- **Client side and cryptography:** E2EE key handling in the browser and IndexedDB (CF `CLIENT-SIDE`).
- **Supply chain and CI:** `.github/workflows`, git hooks, secrets.
- **Webhooks:** inbound email (CF `PROTOCOLS-RPC-AND-MESSAGING`).

Rules to respect in the pilot project: the sensitive dossier stays outside the repo (it is public), and the pilot only reads XXXWld. Because the repo is public, its threat model stays in the private dossier; nothing is added to the XXXWld repo.

## 13. Out of scope for v1

DAST (OWASP ZAP), IAST, RASP and WAF; dynamic reproduction in a sandbox; automatic patching without review; blocking merges in CI from day one (the Action starts as advisory only); OTel telemetry integration.

## 14. Open decisions (for Álvaro)

1. ~~Final name~~ → **Security Engineering Pipeline** (decided 2026-12-18).
2. ~~Language~~ → **English for everything**: code, docs, agent prompts and output (decided 2026-12-18).
3. ~~Default models~~ → **the table in §3, accepted as is** (decided 2026-12-18).
4. ~~Default budget~~ → **$25 per run, $40 per day, `warn` mode** (§6), decided 2026-12-18; recalibrated after the pilot.
5. ~~Threat model in the XXXWld repo~~ → **kept private**, because the repo is public (§5), decided 2026-12-18.
