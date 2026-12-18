import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { dropRepeatedSecrets, normalize, withoutSnippets } from '../lib/deterministic/sarif.mjs';
import { pendingDownloads, scan, update } from '../lib/deterministic/scan.mjs';
import { TOOLS, installGuide, semgrepRules } from '../lib/deterministic/tools.mjs';
import { locate, createDossier } from '../lib/dossier/dossier.mjs';
import { recordFindings } from '../lib/findings.mjs';
import { repository, tempDir } from './helpers.mjs';

const FILES = { 'src/app.js': 'one\ntwo\nthree\n', 'a b/ñ.js': 'one\n', 'package-lock.json': '{\n}\n', '.gitignore': '.env\n' };
const report = (rules, results) => ({ version: '2.1.0', runs: [{ tool: { driver: { name: 'x', rules } }, results }] });
const at = (uri, startLine = 2, extra = {}) => [{ physicalLocation: { artifactLocation: { uri }, region: { startLine, ...extra } } }];

const leaks = (uri, line) => report(
  [{ id: 'generic-api-key', shortDescription: { text: 'Generic API Key' } }],
  [{ ruleId: 'generic-api-key', message: { text: 'found' }, locations: at(uri, line, { snippet: { text: 'S3CR3T' } }) }],
);
const trivyRule = (id, name, score, text) => ({ id, name, shortDescription: { text }, fullDescription: { text }, properties: { 'security-severity': score } });
const PACKAGE = 'Package: lodash\nInstalled Version: 4.17.4\nVulnerability CVE-2019-10744\nSeverity: CRITICAL\nFixed Version: 4.17.12\nLink: x';
const trivy = report([
  trivyRule('CVE-2019-10744', 'LanguageSpecificPackageVulnerability', '9.1', 'Prototype pollution'),
  trivyRule('DS-0002', 'Misconfiguration', '8.0', 'Image user should not be root'),
  trivyRule('aws-key', 'Secret', '9.5', 'AWS key'),
], [
  { ruleId: 'CVE-2019-10744', level: 'error', message: { text: PACKAGE }, locations: at('package-lock.json', 1) },
  { ruleId: 'DS-0002', level: 'error', message: { text: 'Artifact: x\nMessage: Add a USER\nLink: y' }, locations: at('src/app.js', 1) },
  { ruleId: 'aws-key', level: 'error', message: { text: 'Match: ****' }, locations: at('src/app.js', 2) },
]);
const semgrep = (uri) => report([{
  id: 'python.lang.subprocess-shell-true',
  defaultConfiguration: { level: 'error' },
  properties: { tags: ["CWE-78: Improper Neutralization ('OS Command Injection')", 'HIGH CONFIDENCE', 'security'] },
}], [{ ruleId: 'python.lang.subprocess-shell-true', message: { text: 'shell=True\nis \u202Edangerous' }, locations: at(uri, 3) }]);

function project(t, files = FILES) {
  const dir = tempDir(t);
  const root = path.join(dir, 'repo');
  mkdirSync(root);
  repository(root, files);
  return { dir, root, home: path.join(dir, 'home'), out: path.join(dir, 'out') };
}

// Stands in for the scanners: writes the given report where the arguments say.
const fake = (reports, calls = []) => ({
  find: (name) => (name in reports ? name : null),
  exec: async (program, args, options) => {
    calls.push({ program, args, options });
    if (reports[program] instanceof Error) throw reports[program];
    const file = args[args.findIndex((arg) => ['--report-path', '--output'].includes(arg)) + 1];
    writeFileSync(file, typeof reports[program] === 'string' ? reports[program] : JSON.stringify(reports[program]));
  },
});

const rules = (home) => {
  mkdirSync(path.dirname(semgrepRules(home)), { recursive: true });
  writeFileSync(semgrepRules(home), 'rules: []\n');
};

test('each tool gives valid findings that the register accepts', (t) => {
  const { root, home } = project(t);
  const dossier = locate(root, home);
  createDossier(dossier, { visibility: 'private' });
  const all = { gitleaks: leaks('src/app.js', 2), trivy, semgrep: semgrep('src/app.js') };
  const findings = Object.entries(all).flatMap(([tool, sarif]) => {
    const result = normalize(sarif, { tool, root });
    assert.deepEqual(result.left_out, { ignored_files: 0, outside_project: 0, unusable: 0 });
    recordFindings(dossier, result.findings, { origin: `deterministic:${tool}` });
    return result.findings;
  });
  assert.deepEqual(findings.map(({ title, category, cwe, severity, line }) => [title, category, cwe, severity, line]), [
    ['Secret in the code: Generic API Key', 'exposed-secret', 'CWE-798', 'high', 2],
    ['CVE-2019-10744 in lodash', 'vulnerable-dependency', 'CWE-1395', 'critical', 1],
    ['DS-0002: Image user should not be root', 'misconfiguration', 'CWE-unknown', 'high', 1],
    ['Secret in the code: AWS key', 'exposed-secret', 'CWE-798', 'critical', 2],
    ['subprocess-shell-true (Semgrep)', 'os-command-injection', 'CWE-78', 'high', 3],
  ]);
  assert.equal(findings[1].fix, 'Update lodash to 4.17.12.');
  assert.equal(findings[4].confidence, 'high');
  assert.equal(findings[4].fix, 'shell=True is dangerous', 'no line breaks or direction marks');
});

test('places are found whether the tool writes relative, absolute, encoded or URL paths', (t) => {
  const { root } = project(t);
  const file = path.join(root, 'a b', 'ñ.js');
  for (const uri of ['a b/ñ.js', 'a%20b/%C3%B1.js', file, pathToFileURL(file).href]) {
    assert.equal(normalize(leaks(uri, 1), { tool: 'gitleaks', root }).findings[0]?.file, 'a b/ñ.js', uri);
  }
});

test('results outside the project, in ignored files or past the end of a file are counted, not reported', (t) => {
  const { dir, root } = project(t);
  writeFileSync(path.join(root, '.env'), 'KEY=1\n');
  writeFileSync(path.join(dir, 'other.js'), 'x\n');
  const left = (uri, line) => {
    const result = normalize(leaks(uri, line), { tool: 'gitleaks', root, files: ['src/app.js'] });
    assert.equal(result.findings.length, 0);
    return Object.entries(result.left_out).filter(([, count]) => count === 1).map(([name]) => name);
  };
  assert.deepEqual(left('.env', 1), ['ignored_files']);
  assert.deepEqual(left('../other.js', 1), ['outside_project']);
  assert.deepEqual(left('src/app.js', 99), ['unusable']);
});

test('quoted source is removed from a report', () => {
  assert.doesNotMatch(JSON.stringify(withoutSnippets(leaks('src/app.js', 2))), /S3CR3T/);
});

test('a secret that two tools report at the same place is kept once', () => {
  const secret = { cwe: 'CWE-798', file: 'a', line: 1 };
  const other = { cwe: 'CWE-78', file: 'a', line: 1 };
  assert.deepEqual(dropRepeatedSecrets({ gitleaks: [secret, secret], trivy: [secret, other] }), { gitleaks: [secret, secret], trivy: [other] });
});

test('a scan runs outside the project, stores no secret and goes on without missing or broken tools', async (t) => {
  const { root, home, out } = project(t);
  const calls = [];
  const broken = Object.assign(new Error('failed'), { stderr: 'first\nfatal: \u001b[31mno good' });
  const { summary, findings } = await scan({ root, home, out }, fake({ gitleaks: leaks('src/app.js', 2), trivy: broken }, calls));
  assert.deepEqual(Object.entries(summary.tools).map(([name, { status }]) => [name, status]), [['gitleaks', 'ok'], ['trivy', 'failed'], ['semgrep', 'missing']]);
  assert.match(summary.tools.trivy.notes[0], /no good/);
  assert.equal(summary.tools.trivy.notes[0].includes('\u001b'), false);
  assert.equal(findings.gitleaks.length, 1);
  assert.equal(JSON.parse(readFileSync(path.join(out, 'gitleaks.findings.json'), 'utf8')).length, 1);
  assert.doesNotMatch(readFileSync(path.join(out, 'gitleaks.sarif'), 'utf8'), /S3CR3T/);
  assert.ok(calls.every(({ options }) => options.cwd === out));
});

test('an unreadable report counts as a failure and is deleted', async (t) => {
  const { root, home, out } = project(t);
  const { summary } = await scan({ root, home, out }, fake({ gitleaks: '{"half' }));
  assert.equal(summary.tools.gitleaks.status, 'failed');
  assert.equal(existsSync(path.join(out, 'gitleaks.sarif')), false);
});

test('a scan says what it could not check', async (t) => {
  const { root, home, out } = project(t, { ...FILES, 'src/.semgrepignore': '*\n' });
  const reports = { trivy, semgrep: semgrep('src/app.js') };
  const before = await scan({ root, home, out }, fake(reports));
  assert.match(before.summary.tools.trivy.notes[0], /Dependencies were not checked/);
  assert.equal(before.summary.tools.semgrep.status, 'skipped');
  assert.match(before.summary.warnings.join(), /src\/\.semgrepignore/);
  rules(home);
  const after = await scan({ root, home, out }, fake(reports));
  assert.equal(after.summary.tools.semgrep.status, 'ok');
});

test('no scan uses the network or sends metrics, and the project cannot switch rules off', async (t) => {
  const { root, home, out } = project(t);
  rules(home);
  const calls = [];
  await scan({ root, home, out }, fake({ gitleaks: leaks('src/app.js', 2), trivy, semgrep: semgrep('src/app.js') }, calls));
  const args = Object.fromEntries(calls.map(({ program, args: list }) => [program, list.join(' ')]));
  for (const flag of ['--redact', '--ignore-gitleaks-allow', '--config']) assert.ok(args.gitleaks.includes(flag), flag);
  for (const flag of ['--skip-db-update', '--skip-check-update', '--offline-scan', '--disable-telemetry']) assert.ok(args.trivy.includes(flag), flag);
  for (const flag of ['--metrics off', '--disable-nosem', `--config ${semgrepRules(home)}`]) assert.ok(args.semgrep.includes(flag), flag);
  assert.equal(calls.find(({ program }) => program === 'semgrep').options.env.SEMGREP_SEND_METRICS, 'off');
});

test('update downloads only for installed tools and reports what failed', async (t) => {
  const home = path.join(tempDir(t), 'home');
  assert.deepEqual(pendingDownloads(() => null), []);
  const asked = [];
  const ok = { find: (name) => name, exec: async (program) => { asked.push(program); }, fetch: async (url) => { asked.push(url); return { ok: true, status: 200, text: async () => 'rules:\n- id: a\n' }; } };
  assert.deepEqual(await update(home, ok), []);
  assert.deepEqual(asked, ['trivy', TOOLS.semgrep.rulesUrl]);
  assert.match(readFileSync(semgrepRules(home), 'utf8'), /^rules:/);
  const failed = await update(home, { ...ok, fetch: async () => ({ ok: false, status: 503 }) });
  assert.match(failed.join(), /Semgrep rules.*503/);
  assert.match(readFileSync(semgrepRules(home), 'utf8'), /^rules:/, 'the old rules stay');
});

test('there is an install guide for every tool on every platform', () => {
  for (const name of Object.keys(TOOLS)) {
    for (const platform of ['win32', 'darwin', 'linux']) {
      const { commands, page } = installGuide(name, platform);
      assert.ok(commands.length > 0);
      assert.match(page, /^https:/);
    }
  }
});
