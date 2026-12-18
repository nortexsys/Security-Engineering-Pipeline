// Cases adapted from https://github.com/cloudflare/security-audit-skill,
//   skills/security-audit/validate-findings.test.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: rewritten for the schema in schemas/finding.schema.json.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { validateFindings } from '../lib/validate/findings.mjs';
import jsonSchema from '../lib/validate/json-schema.cjs';
import { finding, link, repository, tempDir } from './helpers.mjs';

const CLI = fileURLToPath(new URL('../lib/validate/findings.mjs', import.meta.url));
const { LIMITS, collect, collectSchemaErrors } = jsonSchema;

function cli(t, contents, ...args) {
  const file = path.join(tempDir(t), 'findings.json');
  writeFileSync(file, typeof contents === 'string' || Buffer.isBuffer(contents) ? contents : JSON.stringify(contents));
  return spawnSync(process.execPath, [CLI, ...args, file], { encoding: 'utf8' });
}

const rejects = (values, pattern, options) => assert.match(validateFindings([finding(values)], options).join('\n'), pattern);

test('accepts valid findings and an empty list', (t) => {
  assert.deepEqual(validateFindings([]), []);
  assert.deepEqual(validateFindings([finding(), finding({ cwe: 'CWE-unknown', change: 'introduced', learning: 'x' })]), []);
  assert.match(cli(t, [finding()]).stdout, /PASS: 1 finding/);
});

test('names the field that is wrong', () => {
  for (const field of ['title', 'cwe', 'severity', 'attacker', 'path', 'missing_control', 'impact', 'fix']) {
    const { [field]: removed, ...rest } = finding();
    assert.match(validateFindings([rest]).join(), new RegExp(`missing required field "${field}"`));
  }
  rejects({ severity: 'urgent' }, /\$\[0\]\.severity: invalid value "urgent" \(expected one of "critical"/);
  rejects({ cwe: '639' }, /\.cwe: must match pattern/);
  rejects({ extra: 1 }, /unexpected field "extra"/);
  rejects({ line: 0 }, /\.line: must be at least 1/);
  rejects({ line: 1e21 }, /\.line: must be no greater than/);
  rejects({ title: ' \u200b' }, /\.title: must contain a visible character/);
  assert.match(validateFindings({ findings: [] }).join(), /expected an array/);
  assert.match(validateFindings([null]).join(), /expected object, got null/);
});

test('an agent cannot set the fields that scripts own', () => {
  for (const field of ['id', 'origin', 'status', 'first_seen', 'last_seen', 'verification', 'history']) {
    rejects({ [field]: 'x' }, new RegExp(`field "${field}" is set by scripts`));
  }
});

test('stored findings need the script fields, unique ids and a score in range', () => {
  const stored = finding({
    id: 'F-0123456789', origin: 'agent:diff-reviewer', status: 'open', first_seen: 'a', last_seen: 'b',
    history: [{ ts: 'a', status: 'open', reason: 'Reported' }],
  });
  assert.deepEqual(validateFindings([stored], { stored: true }), []);
  assert.match(validateFindings([finding()], { stored: true }).join(), /missing required field "status"/);
  assert.match(validateFindings([stored, stored], { stored: true }).join(), /duplicate id/);
  const verified = (score) => [{ ...stored, verification: { verdict: 'confirmed', reason: 'r', score } }];
  assert.deepEqual(validateFindings(verified(7.5), { stored: true }), []);
  assert.match(validateFindings(verified(11), { stored: true }).join(), /must be at most 10/);
});

test('rejects unsafe source paths', () => {
  for (const file of ['/etc/passwd', 'C:/x', 'C:\\x', '../x', 'a/../b', './a', 'a//b', '~/x', 'a\\b', 'nul', 'a/con.txt', 'a:b', ' a', 'a\u202eb', 'a.']) {
    rejects({ file }, /\.file: must be a path relative/);
  }
  assert.deepEqual(validateFindings([finding({ file: 'app/[id]/(group)/página.tsx' })]), []);
});

test('the path goes from an entry point to a sink', () => {
  const step = (kind, line) => ({ kind, file: 'a.js', line, description: 'd' });
  assert.deepEqual(validateFindings([finding({ path: [step('sink', 1)] })]), []);
  assert.deepEqual(validateFindings([finding({ path: [step('entrypoint', 1), step('propagation', 2), step('sink', 3)] })]), []);
  rejects({ path: [step('propagation', 1)] }, /one step must be/);
  rejects({ path: [step('sink', 1), step('entrypoint', 2)] }, /path\[0\]\.kind: must be "entrypoint", got "sink"/);
  rejects({ path: [] }, /at least 1 item/);
});

test('--repo checks that files and lines exist', (t) => {
  const repo = repository(path.join(tempDir(t), 'repo'));
  assert.equal(cli(t, [finding()], '--repo', repo).status, 0);
  const missing = cli(t, [finding({ file: 'src/none.js' })], '--repo', repo);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /\$\[0\]\.file: source file "src\/none\.js" does not exist/);
  assert.match(cli(t, [finding({ line: 4 })], '--repo', repo).stderr, /line: 4 is past the end of "src\/app\.js", which has 3 line/);
  assert.match(cli(t, [finding()], '--repo', path.join(repo, 'none')).stderr, /does not exist/);
});

test('--repo rejects a link that leaves the repository', (t) => {
  const dir = tempDir(t);
  const repo = repository(path.join(dir, 'repo'));
  repository(path.join(dir, 'outside'), { 'secret.js': 'a\nb\n' });
  if (!link(t, path.join(dir, 'outside'), path.join(repo, 'linked'), 'junction')) return;
  rejects({ file: 'linked/secret.js' }, /resolves outside the repository/, { repo });
});

test('rejects hostile input without an exception trace', (t) => {
  for (const [input, pattern] of [
    ['{', /invalid JSON/],
    ['[{"title":"a","title":"b"}]', /duplicate object key/],
    [Buffer.from([0x5b, 0xff, 0x5d]), /not valid UTF-8/],
    ['['.repeat(100), /nesting depth limit/],
    [`[${'1,'.repeat(LIMITS.arrayItems)}1]`, /item array limit/],
    [' '.repeat(LIMITS.inputBytes + 1), /byte limit/],
  ]) {
    const result = cli(t, input);
    assert.equal(result.status, 1);
    assert.match(result.stderr, pattern);
    assert.doesNotMatch(result.stderr, /\n\s+at /);
  }
});

test('messages never carry raw control characters', (t) => {
  const { stderr } = cli(t, [finding({ severity: '\u001b[31m\u202e', 'key\u0007': 1 })]);
  assert.doesNotMatch(stderr, /[\u001b\u0007\u202e]/);
  assert.match(stderr, /\\u202e/);
});

test('rejects unsupported schema keywords instead of ignoring them', () => {
  assert.match(collectSchemaErrors({ type: 'string', format: 'uuid' }).join(), /unsupported schema keyword "format"/);
  assert.match(collectSchemaErrors({ type: 'number', maximum: 'x' }).join(), /maximum: expected a finite number/);
  assert.deepEqual(collect(5, { type: 'integer', minimum: 1, maximum: 5 }), []);
});
