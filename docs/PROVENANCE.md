# Provenance of each piece

Legend: **Take** = copied nearly as is (with attribution) · **Adapt** = rewritten from the original · **Idea** = the concept is used, not the code · **Drop** = not used in v1.

Mantis paths are relative to `upstream/mantis/`; CF paths are relative to `upstream/security-audit-skill/skills/security-audit/`.

## Mantis (Google, Apache-2.0)

| Original | Decision | Destination |
|---|---|---|
| `skills/mantis-meta-agent` | Adapt | `security-lead` instructions in `skills/audit`, `skills/review-changes` and `skills/incremental` (main thread, not a subagent) |
| `skills/mantis-summarize`, `mantis-structural-index`, `mantis-architecture` | Adapt (done) | `agents/cartographer.md` + dossier `knowledge/` |
| `skills/mantis-threat-model` | Adapt (done; merge with CF `THREAT-MODEL.md`) | `skills/threat-model`, `agents/cartographer.md` |
| `skills/mantis-history` | Adapt (done) | `agents/historian.md` |
| `skills/mantis-plan` | Adapt (done) | `agents/planner.md` |
| `skills/mantis-researcher` | Adapt (done; merge with CF `UNIT-REVIEW.md`) | `agents/unit-reviewer.md` |
| `skills/mantis-review`, `mantis-critic`, `mantis-calibrate` | Adapt (done; merge with CF second check) | `agents/verifier.md` |
| `skills/mantis-dedupe` | Idea (done) | `joinFindings` in `lib/unit-review/replies.mjs` joins equal findings; the `chain-analyst` groups those with one root cause |
| `skills/mantis-chain` | Adapt (done; merge with CF `unit-review/chain.md`) | `agents/chain-analyst.md` |
| `skills/mantis-patch` | Adapt | `agents/patcher.md`, `skills/patch` (phase 7) |
| `skills/mantis-report`, `mantis-reflect` | Adapt (done) | `agents/reporter.md` |
| `skills/mantis-advise` | Adapt | `skills/ask` |
| `skills/mantis-reproduce` | Drop in v1 | (sandbox, later) |
| `skills/mantis-pipeline-adapter` | Idea | guide for designing the workflows |
| `reference/core/knowledge.py`, `memory.py`, `database.py` | Idea | file-based JSON dossier (DESIGN §5) |
| `reference/scripts/mcp_server.py` | Idea (phase 7, optional) | deterministic MCP server |
| `reference/core/sarif.py` | Idea | report output in SARIF (Phase 4) |
| `reference/core/exclusions.py`, `depth.py`, `budget.py`, `cost.py` | Idea | scope, depth and budget config |
| `reference/test_targets/`, `reference/test_scan/` | Take (as tests) | `audit` smoke test |
| rest of `reference/` (ADK harness, GCE/gVisor sandbox) | Drop | calls the API on its own and does not run on native Windows |
| `action/`, PR workflows | Drop | untested according to its authors |

## Cloudflare security-audit-skill (MIT)

| Original | Decision | Destination |
|---|---|---|
| `ATTACK-CLASSES.md` and the per-domain catalogs (`WEB-PROTOCOL-AND-AUTH`, `CLIENT-SIDE`, `AI-AND-LLM`, `SUPPLY-CHAIN-AND-RELEASE`, `CLOUD-AND-DEPLOYMENT`, `PROTOCOLS-RPC-AND-MESSAGING`, `DATA-ISOLATION-AND-LIFECYCLE`, `RESOURCE-EXHAUSTION-AND-AVAILABILITY`, `DESKTOP-MOBILE-AND-LOCAL-IPC`, `MEMORY-SAFETY-AND-BINARY`) | Take (done, unchanged) | `skills/audit/references/` |
| `FRAMEWORK-DEFAULTS.md`, `framework-defaults.cjs`, `attack-classes.cjs` | Take / adapt (done) | `skills/audit/references/FRAMEWORK-DEFAULTS.md`, `lib/attack-classes.mjs` |
| `THREAT-MODEL.md` (format) | Adapt (done) | `skills/threat-model` |
| `UNIT-REVIEW.md`, `unit-review/*` (`plan-units`, `merge-units`, `cross-unit`, `final-report`, `candidate-rules`, `entry-*`, `chain`) | Adapt (done) | `lib/unit-review/`, `agents/unit-reviewer.md`, `agents/chain-analyst.md` |
| `DIFF-REVIEW.md`, `diff-review/*` (`build-packet`, `gate`, `review-schema.json`, `verify.md`) | Adapt (done) | `lib/diff-review/`, `lib/review-changes.mjs`, `skills/review-changes`, `agents/diff-reviewer.md`. Left out: the pipeline variables and the CI outputs (Phase 7), and the host mode |
| `VALIDATION-AND-REPORTING.md`, `report-schema.json`, `validate-findings.cjs` | Adapt | `schemas/finding.schema.json`, `lib/validate/` (the schema interpreter is ported; the report checks are rewritten for our schema). The baseline format and the stable ids of `merge-units`/`gate` are in `lib/baseline.mjs` and `lib/findings.mjs` |
| `advise.cjs` | Adapt (done) | `lib/advise.mjs` (with real data from the usage log) |
| `safe-git.cjs`, `safe-open.cjs`, `target-files.cjs` | Take (done, unchanged) | `lib/safe/`; the tests that need scripts of later phases are left out until those are ported |
| `deps/*` (OSV), `scan-deps-zip.test.cjs` | Take (done) | `lib/deterministic/deps/`, `tests/deterministic/`. `gitStartWarning` of `plan-units.cjs` is copied into `scan-deps.cjs` |
| `prompt-parts.md` | Adapt (done) | `lib/unit-review/prompt-parts.md`, inserted in the packets; the safety rules are in every `agents/*.md` |
| `org-context.cjs`, `ORG-CONTEXT-TEMPLATE.md` | Idea | organization context in `config.json` |
| `DELEGATION.md`, `delegate/run-agents.cjs` | Drop | we use Claude Code's native subagents |
| Six-phase audit (`RECONNAISSANCE.md`, `HUNTING.md`, `validate-coverage-ledger.cjs`) | Drop in v1 | later, together with the sandbox |
| `bench/` | Adapt (done, development only) | `scripts/bench/`: the case builder, the control and grading prompts (read from `upstream/`) and the measures. Rewritten in Node.js, since the original runner needs Linux |
| `containers/` | Take | `containers/` (recommended for third-party repos) |

## Álvaro's ASOC proposal

| Original | Decision | Destination |
|---|---|---|
| gitleaks, Trivy, Semgrep CE + SARIF | Take (done) | `lib/deterministic/{tools,scan,sarif}.mjs`, written by us |
| Baseline, block only what is new | Take | `baseline` + `gate` |
| LLM never the only detector, output treated as a hypothesis | Take | design principle + `verifier` |
| OWASP ZAP (DAST), Checkov, Syft, WAF | Out of v1 | |
