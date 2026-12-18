// Past security fixes of a project, for the historian. No agent of the audit has git,
// so this script reads the history.
//
// Source: https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/unit-review/cross-unit.cjs (historySeeds) at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: an ES module; reduced to the selection of the commits.

import { ownsHistory } from '../project-id.mjs';
import safeGit from '../safe/safe-git.cjs';
import { brief } from './packets.mjs';
import { roleOfPath } from './review-files.mjs';

const LIMITS = { commits: 15, diffLines: 20, files: 10, scan: 5000, tries: 200 };
const FIX_GREP = 'security|vuln|CVE-|GHSA-|xss|csrf|ssrf|inject|bypass|auth|escape|sanitiz|overflow|traversal|leak';
const FIX_STRONG = /(security|vuln|xss|csrf|ssrf|traversal|bypass|sanitiz)/i;
const FIX_WEAK = /(inject|auth(?!or)|escap|overflow|leak)/i;
const FIX_WORD = /\b(fix|prevent|harden|patch|restrict|reject|deny|denies|validat|check|block|close|guard|enforc|protect|limit|require)/i;
const FIX_TICKET = /\b(CVE-\d{4}-\d+|GHSA-[\w-]+)/i;
// An update of a dependency is a fix with no root cause in this code.
const DEP_BUMP = /\b(bump|update|upgrade)s?\b[^:]*\b(packages?|dependenc|versions?|to v?\d)/i;
const MANIFEST = /(^|\/)(package\.json|go\.(mod|sum)|Cargo\.toml|requirements[^/]*\.txt|pyproject\.toml|Gemfile|pom\.xml|build\.gradle(\.kts)?|[^/]*\.lock|\.nvmrc|\.node-version|\.tool-versions)$/;

// Returns { items, reason }: the commits that name a security fix, the strongest
// first, or why there are none.
export function historyItems(root) {
  if (!ownsHistory(root)) return { items: [], reason: 'the project has no git repository of its own' };
  const git = (args) => safeGit.gitTarget(root, args, { maxBuffer: 64 * 1024 * 1024 }).toString('utf8');
  const attempt = (args) => {
    try {
      return git(args);
    } catch (error) {
      safeGit.rethrowRefused(error);
      return null;
    }
  };
  const count = Number(attempt(['rev-list', '--count', 'HEAD'])?.trim() ?? 0);
  if (count === 0) return { items: [], reason: 'there is no git history' };
  if (count === 1) {
    return { items: [], reason: attempt(['rev-parse', '--is-shallow-repository'])?.trim() === 'true' ? 'the clone is shallow' : 'the history has one commit' };
  }
  const log = attempt(['log', '--no-merges', '-i', '-E', `--grep=${FIX_GREP}`, '-n', String(LIMITS.scan), '--date=short', '--format=%H%x1f%ad%x1f%s%x1f%b%x1e']);
  if (log === null) return { items: [], reason: 'git log failed' };
  const candidates = log.split('\x1e').flatMap((record, order) => {
    const [sha = '', date, subject = '', body = ''] = record.replace(/^\n+/, '').split('\x1f');
    if (!/^[0-9a-f]{40,64}$/.test(sha) || DEP_BUMP.test(subject)) return [];
    const score = (FIX_TICKET.test(`${subject}\n${body}`) ? 3 : 0) + (FIX_STRONG.test(subject) ? 2 : 0) + (FIX_WEAK.test(subject) && FIX_WORD.test(subject) ? 1 : 0);
    return score > 0 ? [{ sha, date, subject, body, score, order }] : [];
  }).sort((a, b) => b.score - a.score || a.order - b.order);

  const items = [];
  for (const commit of candidates.slice(0, LIMITS.tries)) {
    if (items.length >= LIMITS.commits) break;
    const files = attempt(['show', '--format=', '--name-only', '-z', commit.sha])?.split('\0').filter(Boolean) ?? [];
    const code = files.filter((file) => roleOfPath(file).review && !MANIFEST.test(file)).slice(0, LIMITS.files);
    if (code.length === 0) continue;
    const change = attempt(['show', '--format=', '--no-color', '--unified=1', commit.sha, '--', ...code]);
    if (change === null) continue;
    const diff = change.split('\n').filter((line) => /^(\+\+\+ |@@|[+-])/.test(line) && !line.startsWith('--- ')).slice(0, LIMITS.diffLines);
    items.push({
      id: `H-${String(items.length + 1).padStart(3, '0')}`,
      commit: commit.sha.slice(0, 12),
      date: commit.date,
      subject: brief(commit.subject, 200),
      message: brief(commit.body, 300),
      files: code.join(', '),
      diff: diff.map((line) => line.slice(0, 200)),
    });
  }
  return { items, reason: items.length > 0 ? null : 'no commit names a security fix' };
}
