---
name: usage
description: Show the Security Engineering Pipeline usage log (tokens and API-equivalent USD for today, the last 7 days and this month, by project, command and agent) or export it as CSV.
argument-hint: "[--export csv]"
allowed-tools: Bash(node "${CLAUDE_PLUGIN_ROOT}/lib/ledger/usage.mjs"), Bash(node "${CLAUDE_PLUGIN_ROOT}/lib/ledger/usage.mjs" --export csv)
---

Run one command with Bash:

- By default: `node "${CLAUDE_PLUGIN_ROOT}/lib/ledger/usage.mjs"`
- If the user asked to export the log: `node "${CLAUDE_PLUGIN_ROOT}/lib/ledger/usage.mjs" --export csv`

Show its output to the user as it is, with every table and note. Do not recalculate or estimate any figure. If the command fails, show the error.

User arguments: $ARGUMENTS
