#!/usr/bin/env node
// Checks findings against schemas/finding.schema.json and the rules it cannot state.
//
// Usage: node lib/validate/findings.mjs [--repo <dir>] <findings.json>
// The file holds a JSON array of findings as an agent returns them. With --repo,
// every file and line must exist in the repository. Exit status: 0 valid, 1 not.
//
// The rules on paths, trace order and source locations are adapted from
// https://github.com/cloudflare/security-audit-skill,
//   skills/security-audit/validate-findings.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).

import path from 'node:path';
import { parseArgs } from 'node:util';
import { PLUGIN_ROOT, isMain } from '../paths.mjs';
import jsonSchema from './json-schema.cjs';

const {
  LIMITS, collect, createErrorList, enforceJsonTextLimits, escapeUnsafeDiagnosticCharacters, inspectSourceFile,
  isSafeRelativeSourcePath, loadSchema, readFileWithinLimit, resolveRepositoryRoot, safeQuote,
} = jsonSchema;

const SCHEMA = loadSchema(path.join(PLUGIN_ROOT, 'schemas', 'finding.schema.json'));
// Scripts set these. An agent that could set them could close its own finding.
const SCRIPT_FIELDS = ['id', 'origin', 'status', 'first_seen', 'last_seen', 'verification', 'history'];
const STORED_FIELDS = SCRIPT_FIELDS.filter((field) => field !== 'verification');

function locations(finding) {
  const steps = Array.isArray(finding.path) ? finding.path : [];
  return [[finding, ''], ...steps.map((step, index) => [step, `.path[${index}]`])].filter(([item]) => item && typeof item === 'object');
}

function checkRules(finding, at, errors) {
  for (const [item, where] of locations(finding)) {
    if (typeof item.file === 'string' && !isSafeRelativeSourcePath(item.file)) {
      errors.push(`${at}${where}.file: must be a path relative to the repository, with "/" and no ".."`);
    }
    if (item.line > LIMITS.sourceLine) errors.push(`${at}${where}.line: must be no greater than ${LIMITS.sourceLine}`);
  }
  const kinds = Array.isArray(finding.path) ? finding.path.map((step) => step?.kind) : [];
  if (kinds.length === 1 && kinds[0] === 'propagation') {
    errors.push(`${at}.path[0].kind: a path of one step must be "entrypoint" or "sink"`);
  }
  if (kinds.length > 1) {
    kinds.forEach((kind, index) => {
      const expected = index === 0 ? 'entrypoint' : index === kinds.length - 1 ? 'sink' : 'propagation';
      if (kind !== expected) errors.push(`${at}.path[${index}].kind: must be "${expected}", got ${safeQuote(kind)}`);
    });
  }
}

function checkLocations(finding, at, root, inspected, errors) {
  for (const [item, where] of locations(finding)) {
    if (!isSafeRelativeSourcePath(item.file) || !Number.isInteger(item.line)) continue; // already reported
    if (!inspected.has(item.file)) inspected.set(item.file, inspectSourceFile(root, item.file, false));
    const source = inspected.get(item.file);
    if (source.reason) errors.push(`${at}${where}.file: ${source.reason}`);
    else if (item.line > source.lines) {
      errors.push(`${at}${where}.line: ${item.line} is past the end of ${safeQuote(item.file)}, which has ${source.lines} line(s)`);
    }
  }
}

// Returns a list of messages, empty when all findings are valid.
// stored: the findings come from the register, so the script fields are required
// instead of forbidden.
export function validateFindings(findings, { repo = null, stored = false } = {}) {
  const errors = createErrorList();
  if (!Array.isArray(findings)) return ['$: expected an array of findings'];
  const root = repo === null ? null : resolveRepositoryRoot(repo);
  if (repo !== null && root === null) return ['$: the repository folder does not exist'];
  const inspected = new Map();
  const ids = new Set();
  findings.forEach((finding, index) => {
    const at = `$[${index}]`;
    errors.push(...collect(finding, SCHEMA, at));
    if (finding === null || typeof finding !== 'object' || Array.isArray(finding)) return;
    for (const field of stored ? STORED_FIELDS : SCRIPT_FIELDS) {
      if (stored && !(field in finding)) errors.push(`${at}: missing required field "${field}"`);
      if (!stored && field in finding) errors.push(`${at}: field "${field}" is set by scripts, not by agents`);
    }
    if (stored && ids.has(finding.id)) errors.push(`${at}.id: duplicate id ${safeQuote(finding.id)}`);
    ids.add(finding.id);
    checkRules(finding, at, errors);
    if (root !== null) checkLocations(finding, at, root, inspected, errors);
  });
  return [...errors];
}

// Reads a findings file written by an agent, with limits on its size and shape.
export function readFindingsFile(file) {
  const text = readFileWithinLimit(file);
  enforceJsonTextLimits(text);
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('invalid JSON');
  }
}

if (isMain(import.meta.url)) {
  try {
    const { values, positionals } = parseArgs({ allowPositionals: true, options: { repo: { type: 'string' } } });
    if (positionals.length !== 1) throw new Error('usage: findings.mjs [--repo <dir>] <findings.json>');
    const findings = readFindingsFile(positionals[0]);
    const errors = validateFindings(findings, { repo: values.repo ?? null });
    for (const message of errors) console.error(`ERROR: ${message}`);
    if (errors.length > 0) {
      console.error(`FAIL: ${errors.length} error(s)`);
      process.exitCode = 1;
    } else {
      console.log(`PASS: ${findings.length} finding(s) valid`);
    }
  } catch (error) {
    console.error(`FAIL: ${escapeUnsafeDiagnosticCharacters(error.message)}`);
    process.exitCode = 1;
  }
}
