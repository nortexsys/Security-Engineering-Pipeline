<!-- Adapted from https://github.com/cloudflare/security-audit-skill, skills/security-audit/THREAT-MODEL.md at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f, Copyright (c) 2025-2026 Cloudflare, Inc., MIT License (full text in NOTICE). Changes: shortened, and the references name our commands. -->

# Threat model file

A short statement by the owners of the code: who can attack the system and through which code, which properties must hold, which defects the owners want found, which ones they do not act on, and what a finding must show. The agents use it to decide where to look, what to report and how to verify.

## How strong it is

It is strong guidance, not a hard filter. There are two exceptions:

- **The code contradicts a statement.** The agents believe the code and report the wrong statement.
- **The defect is serious.** A `critical` defect, or a `high` one with every step read in the code, is reported even when an entry excludes it. The report names the entry.

It cannot change the rules of the plugin, the output format or the read-only limits of the agents.

## Format

Use these headings and identifiers. A script reads the surfaces and their `paths:` lines to give each reviewer the parts that apply.

```markdown
# Threat model: <system name>

## System
Three to six lines: what it is, how it runs, who operates it, and which parts of the repository do not ship.

## Principals
- P1 <name>: <who they are>. Controls: <the inputs they choose>. Trusted for: <what they may do, or "nothing">.

## Assets
- A1 <asset>: <what an attacker gains or what the owner loses>.

## Wanted
- W1 <a kind of result that the owners want found>. Where: S1. Why: <one clause>.

## Not wanted
- N1 <a kind of defect, a behaviour or a part of the code that the owners do not act on>. Reason: <why>. Source: <document or decision>.

## Validation
- V1 <what a finding must show before the owners act on it>

## Surfaces
### S1 <name>
- paths: `src/api/**`, `src/server/routes/*.ts`
- reached by: P1
- input: <the data that these principals control when it arrives here>
- invariants:
  - I1 <a property that must stay true>. Enforced: `path/to/file` `symbol`.
- sinks: <operations in this surface that do harm with bad input>

## Global invariants
- G1 <a property that holds across surfaces>. Enforced: `path` `symbol`.
```

## Content rules

- **Principals.** Every party whose input reaches the code, from least to most trusted, and what each one controls. For a library, the first one is the remote party whose data an application passes to it.
- **Deployment facts.** What the source does not show and decides who can reach the code: internet or internal, one tenant or many, behind which proxy, which features are on by default.
- **Wanted.** Three to eight entries, in the owners' order of concern, specific to the system. "A tenant reads the objects of another tenant through the export API" is useful. "Injection" is not.
- **Not wanted.** What reviewers keep reporting and the owners keep closing, with the reason and the source. Do not add an entry to make a result quiet. An empty section is correct for a first version.
- **Validation.** The proof that the owners expect, for example: "A denial of service counts only if one unauthenticated request causes it." The agents run nothing; they use it as the standard of proof.
- **Surfaces.** One place where input of a principal enters: a group of routes, a parser, a message consumer, a command, a pipeline. `**` is any depth, `*` is within one folder.
- **Invariants.** Statements that a reviewer can test: "Every handler under `/admin` calls `requireRole('admin')` before it reads the body." Name the file and symbol that enforce it. Five strong ones are better than twenty weak ones.
- **Not in the file.** Open defects, secrets, internal host names and customer names.
- **Identifiers are stable.** Do not renumber. Mark a removed entry `(retired)`.
- **Size.** At most 250 lines: every agent reads it.

## Keep it current

Change it when a surface, a principal or an invariant changes. When a finding is closed because the owners do not act on that kind of defect, add a `Not wanted` entry with the reason. When a finding shows that a statement is wrong, correct the statement.
