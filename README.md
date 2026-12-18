# Security Engineering Pipeline (starter kit)

A security department for your projects: a Claude Code plugin with a team of subagents that audits code, reviews each change before the PR, remembers each project and logs its own usage.

Built on [google/mantis](https://github.com/google/mantis) (Apache-2.0) and [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT).

## What is in the kit

| File | Purpose |
|---|---|
| `CLAUDE.md` | Rules Claude Code loads in every session |
| `docs/DESIGN.md` | What is being built and why |
| `docs/PLAN.md` | Phases with acceptance criteria |
| `docs/PROVENANCE.md` | Where each piece comes from |
| `docs/STATUS.md` | Where we are |
| `upstream.lock.json` | Pinned Mantis and Cloudflare commits |
| `.claude-plugin/` | Plugin and marketplace manifests |
| `START-PROMPT.md` | The first message for Claude Code |

## Getting started

1. Copy this folder to where you will work (for example `C:\Users\admin\proyectos\security-engineering-pipeline`). The repository is `github.com/nortexsys/Security-Engineering-Pipeline`; `START-PROMPT.md` tells Claude Code to push the kit there.
2. You need Node.js 18 or later and git.
3. Open Claude Code in that folder and paste the contents of `START-PROMPT.md`.
