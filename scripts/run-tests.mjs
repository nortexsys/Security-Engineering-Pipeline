#!/usr/bin/env node
// Runs every tests/**/*.test.mjs file with node --test. The files are listed
// explicitly because a bare `node --test` would also run the suites in upstream/,
// and directory and glob arguments behave differently across Node.js versions.

import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function testFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return testFiles(full);
    return entry.name.endsWith('.test.mjs') ? [full] : [];
  });
}

const files = testFiles(path.join(ROOT, 'tests')).sort();
if (files.length === 0) {
  console.error('no test files found in tests/');
  process.exit(1);
}
const { status, error } = spawnSync(process.execPath, ['--test', ...files], { cwd: ROOT, stdio: 'inherit' });
if (error) console.error(error.message);
process.exit(status ?? 1);
