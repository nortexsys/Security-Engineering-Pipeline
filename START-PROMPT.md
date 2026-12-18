We are building the `security-engineering-pipeline` plugin. Read, in this order: `CLAUDE.md`, `docs/STATUS.md`, `docs/DESIGN.md`, `docs/PLAN.md` and `docs/PROVENANCE.md`.

First, connect this folder to its GitHub repository:
- Run `git rev-parse --show-toplevel` first. If it shows a parent folder (for example `C:\Users\admin`), that is NOT this project's repo: run `git init` here so this folder has its own repository.
- Set the remote to `https://github.com/nortexsys/Security-Engineering-Pipeline.git` (it is empty and private), make the kit the first commit ("Add starter kit: design, plan, provenance, plugin manifest"), and push it to `main`.

Then carry out **Phase 0** of the plan, task by task:
- Before writing the plugin configuration, check the current Claude Code documentation for the format of plugins, subagents, skills and hooks.
- One commit per task, pushed to `main`.
- When done, check the phase's acceptance criteria, update `docs/STATUS.md` and stop. Show me what you did before moving on to Phase 1.

If anything in the design does not match what you find in the `upstream/` sources or in the documentation, do not improvise: record it in `docs/STATUS.md` as a pending decision and ask me.
