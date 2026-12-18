// Turns the SARIF output of gitleaks, Trivy and Semgrep into findings (DESIGN §8).
//
// A scanner knows a place and a rule, not an attacker or a path, so those fields say
// that nobody has determined them yet. The verifier works on these findings later.

import { existsSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateFindings } from '../validate/findings.mjs';

export const SECRET = 'exposed-secret';
const NOT_ANALYSED = 'Not determined: reported by a scanner and not verified yet.';
const MAX_TEXT = 600;

// Messages can quote reviewed code: one line, no control characters, bounded.
function clean(text, fallback) {
  const line = String(text ?? '').replace(/[\p{C}\p{Z}\s]+/gu, ' ').trim();
  const chars = Array.from(line);
  return (chars.length > MAX_TEXT ? `${chars.slice(0, MAX_TEXT - 1).join('')}…` : line) || fallback;
}

const slug = (text) => text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');

// Removes the quoted source from a report, because it can hold the secret itself.
export function withoutSnippets(value) {
  if (Array.isArray(value)) return value.map(withoutSnippets);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value)
    .filter(([key]) => key !== 'snippet' && key !== 'contextRegion')
    .map(([key, item]) => [key, withoutSnippets(item)]));
}

// Tools write absolute paths, relative paths or file URLs, percent-encoded or not.
// Returns a path relative to root with "/", or null when it is outside.
function projectPath(uri, root) {
  if (typeof uri !== 'string' || uri === '') return null;
  const names = [uri];
  try {
    names.push(uri.startsWith('file:') ? fileURLToPath(uri) : decodeURIComponent(uri));
  } catch {
    // not encoded
  }
  for (const name of names) {
    for (const base of [root, realpathSync.native(root)]) {
      const relative = path.relative(base, path.resolve(base, name));
      if (relative === '' || relative.startsWith('..') || path.isAbsolute(relative)) continue;
      if (existsSync(path.join(root, relative))) return relative.split(path.sep).join('/');
    }
  }
  return null;
}

function severityOf(rule, result) {
  const score = Number.parseFloat(rule.properties?.['security-severity']);
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score >= 0) return 'low';
  const level = result.level ?? rule.defaultConfiguration?.level ?? 'warning';
  return { error: 'high', warning: 'medium' }[level] ?? 'low';
}

const field = (text, name) => new RegExp(`^${name}: *(.+)$`, 'm').exec(text)?.[1].trim();

const secret = (description) => ({
  title: `Secret in the code: ${description}`,
  category: SECRET,
  cwe: 'CWE-798',
  confidence: 'medium',
  missing_control: 'Secrets must be kept outside the code.',
  impact: 'Anyone who can read the code can use the secret, if it is real and still valid.',
  fix: 'Revoke the secret, remove it from the code and load it from the environment or a secret store.',
});

const DESCRIBE = {
  gitleaks: ({ rule, ruleId }) => ({
    ...secret(rule.shortDescription?.text ?? ruleId), severity: 'high', detail: `Matches the gitleaks rule ${ruleId}.`,
  }),
  trivy: ({ rule, ruleId, message }) => {
    const about = rule.shortDescription?.text || ruleId;
    if (rule.name === 'Secret') return { ...secret(about), detail: `Matches the Trivy rule ${ruleId}.` };
    if (rule.name === 'Misconfiguration') {
      const detail = field(message, 'Message') ?? about;
      return {
        title: `${ruleId}: ${about}`,
        category: 'misconfiguration',
        cwe: 'CWE-unknown',
        confidence: 'high',
        missing_control: about,
        impact: rule.fullDescription?.text || about,
        fix: `Correct the configuration: ${detail}`,
        detail,
      };
    }
    const name = field(message, 'Package') ?? 'a package';
    const version = field(message, 'Installed Version') ?? 'unknown';
    const fixed = field(message, 'Fixed Version');
    return {
      title: `${ruleId} in ${name}`,
      category: 'vulnerable-dependency',
      cwe: 'CWE-1395',
      confidence: 'medium',
      missing_control: `${name} ${version} has a known vulnerability.`,
      impact: about,
      fix: fixed ? `Update ${name} to ${fixed}.` : `No fixed version of ${name} is published.`,
      detail: `${name} ${version} is affected by ${ruleId}.`,
    };
  },
  semgrep: ({ rule, ruleId, message }) => {
    const tags = (rule.properties?.tags ?? []).filter((tag) => typeof tag === 'string');
    const weakness = tags.find((tag) => /^CWE-[1-9]\d{0,4}\b/.test(tag)) ?? '';
    const cwe = /^CWE-\d+/.exec(weakness)?.[0] ?? 'CWE-unknown';
    const name = /\('([^']+)'\)/.exec(weakness)?.[1];
    return {
      title: `${ruleId.split('.').at(-1)} (Semgrep)`,
      category: slug(name ?? '') || (cwe === 'CWE-unknown' ? 'static-analysis' : cwe.toLowerCase()),
      cwe,
      confidence: tags.map((tag) => /^(HIGH|MEDIUM|LOW) CONFIDENCE$/.exec(tag)?.[1].toLowerCase()).find(Boolean) ?? 'medium',
      missing_control: `The code matches the Semgrep rule ${ruleId}.`,
      impact: weakness || message,
      fix: message,
      detail: message,
    };
  },
};

// files: the paths git knows, or null to accept every file of the project.
// Returns the findings, and how many results were left out and why.
export function normalize(sarif, { tool, root, files = null }) {
  if (!Array.isArray(sarif?.runs)) throw new Error('not a SARIF report');
  const known = files && new Set(files);
  const left = { ignored_files: 0, outside_project: 0, unusable: 0 };
  const findings = [];
  for (const run of sarif.runs) {
    const rules = run.tool?.driver?.rules ?? [];
    const byId = new Map(rules.map((rule) => [rule.id, rule]));
    for (const result of run.results ?? []) {
      const ruleId = String(result.ruleId ?? rules[result.ruleIndex]?.id ?? 'unknown');
      const rule = byId.get(ruleId) ?? {};
      const place = result.locations?.[0]?.physicalLocation;
      const file = projectPath(place?.artifactLocation?.uri, root);
      if (file === null) {
        left.outside_project += 1;
        continue;
      }
      if (known && !known.has(file)) {
        left.ignored_files += 1;
        continue;
      }
      const line = place.region?.startLine || 1;
      const { detail, severity, ...values } = DESCRIBE[tool]({ rule, ruleId, message: String(result.message?.text ?? '') });
      const finding = {
        ...Object.fromEntries(Object.entries(values).map(([key, value]) => [key, clean(value, NOT_ANALYSED)])),
        severity: severity ?? severityOf(rule, result),
        file,
        line,
        attacker: NOT_ANALYSED,
        path: [{ kind: 'sink', file, line, description: clean(detail, ruleId) }],
      };
      if (validateFindings([finding], { repo: root }).length > 0) left.unusable += 1;
      else findings.push(finding);
    }
  }
  return { findings, left_out: left };
}

// Several tools look for secrets. Keeps the first report of each place.
export function dropRepeatedSecrets(byTool) {
  const seen = new Set();
  return Object.fromEntries(Object.entries(byTool).map(([tool, findings]) => {
    const own = new Set();
    const kept = findings.filter((finding) => {
      if (finding.cwe !== 'CWE-798') return true;
      const place = `${finding.file}:${finding.line}`;
      own.add(place);
      return !seen.has(place);
    });
    own.forEach((place) => seen.add(place));
    return [tool, kept];
  }));
}
