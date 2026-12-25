# Security Engineering Pipeline

> **Status: stopped (2026-12-25).** The plugin works, but it did not find more than the tool it is based on. The code and the full record stay here to read and reuse. For real use, go to [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill).

A Claude Code plugin that acts as a security department: a team of read-only subagents that audits a codebase, reviews a change before it is merged, remembers the findings of each project, and shows what every run costs.

It is built on [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) and [google/mantis](https://github.com/google/mantis) (Apache-2.0). `docs/PROVENANCE.md` says where each piece comes from.

## What it does

| Command | What it does |
|---|---|
| `setup` | Detects the stack and the scanners, and creates a private dossier outside the repository |
| `threat-model` | Drafts the threat model, which the owner corrects |
| `audit` | Reviews every unit of code, checks each finding with another agent, and writes a report with SARIF |
| `incremental` | Audits only what changed since the last audit |
| `review-changes` | Reviews one change and answers pass, warn or block |
| `ask` | Answers one security question about the code |
| `findings` | Lists the findings and records the owner's decision on each one |
| `usage` | Shows tokens and cost by project, command and agent |

Some choices that worked: reviewers have no shell and no write tools, findings never enter the reviewed repository, scripts are deterministic with no runtime dependencies (Node.js 18 or later, on Windows, macOS and Linux), and every run with several agents shows an estimate first.

## How it ended

The stop rule was written before there were any results: go on only if the audit finds real defects that Cloudflare's does not see, or if its register of findings proves useful in daily work. Then both tools audited the same code, and two judges that did not know which tool had found what reviewed the 91 findings.

| | This plugin | Cloudflare's skill |
|---|--:|--:|
| Real defects found, of the 5 of medium severity that both judges agreed on | 4 | 4 |
| Cost of the full audit (USD equivalent) | $47.65 | $74.52 |
| Known defects found when reviewing one change, of 8 | 7 | 7 |
| Cost of that benchmark, 24 changes | $6.79 | $1.87 |

A tie, from one run of each on one project, judged by models and not by a human expert. A cheaper full audit does not justify a second tool with the same method, and nothing left in the plan would have found more defects. So the project stopped.

- [`docs/pilot-report.md`](docs/pilot-report.md): the comparison and its limits.
- [`docs/bench/2026-12-19-review-changes.md`](docs/bench/2026-12-19-review-changes.md): the benchmark for single changes.

## Lessons

- **Write the stop rule first.** It made the decision easy when the result was a tie.
- **Compare with the best alternative early.** The comparison was worth more than any feature.
- **Judge blind.** It takes the author's preference out of the count.
- **Plan for usage limits.** They cut a long audit twice, and resuming it by hand was the worst part of using the tool.

## Known defects

- `audit` does not resume well after a usage limit: the end of the session closes the run, and agents that the limit killed leave records without an end.
- `review-changes` costs 3.6 times as much as Cloudflare's diff review.

## Try it

```
/plugin marketplace add nortexsys/Security-Engineering-Pipeline
/plugin install security-engineering-pipeline@security-engineering-pipeline
```

It is not maintained. `npm test` runs the tests. `docs/DESIGN.md`, `docs/PLAN.md` and `docs/STATUS.md` keep the design, the plan and the history; `START-PROMPT.md` is the message that started the work.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
