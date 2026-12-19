#!/usr/bin/env node
// Runs the scanners that are installed and turns their reports into findings.
//
// Usage: node lib/deterministic/scan.mjs run [--out <dir>] [--cwd <dir>]
//        node lib/deterministic/scan.mjs update [--yes]
//
// run     uses no network. It writes <tool>.sarif, <tool>.findings.json and scan.json
//         to --out (default: a new folder under runs/ in the private dossier).
// update  downloads what the scanners need. Without --yes it only says what it would
//         contact and exits with status 4. Ask the user before adding --yes.

import { execFile } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { parseArgs, promisify } from 'node:util';
import { isSetUp, locate } from '../dossier/dossier.mjs';
import { ensureHome, writeAtomic, writeJson } from '../files.mjs';
import { gitFiles } from '../git-files.mjs'; // refuses a repository that could make git run a program
import { isMain, sepHome } from '../paths.mjs';
import jsonSchema from '../validate/json-schema.cjs';
import { dropRepeatedSecrets, normalize, withoutSnippets } from './sarif.mjs';
import { TOOLS, findProgram, semgrepRules } from './tools.mjs';

const NOT_APPROVED = 4;
const TIMEOUT_MS = 20 * 60 * 1000;
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
// The scanners obey these files of the reviewed project and have no supported switch
// for it, so the user is told when they are there.
const SILENCERS = /(^|\/)(\.semgrepignore|\.gitleaksignore)$/;

const execute = (program, args, { cwd, env = {} }) => promisify(execFile)(program, args, {
  cwd, env: { ...process.env, ...env }, timeout: TIMEOUT_MS, maxBuffer: 64 * 1024 * 1024, windowsHide: true,
});

// The last lines a tool printed, or the end of one long line: the cause comes last.
const reason = (error) => {
  const text = String(error.stderr ?? '').trim().split(/\r?\n/).slice(-3).join(' ') || error.message;
  return jsonSchema.escapeUnsafeDiagnosticCharacters(text.replace(/\s+/g, ' ').slice(-500));
};

async function runTool(name, { root, home, out, files, find, exec }) {
  const tool = TOOLS[name];
  const program = find(name);
  if (!program) return { status: 'missing', notes: [`Not installed: no scan for ${tool.finds}.`], findings: [] };
  const report = path.join(out, `${name}.sarif`);
  const { args, skip, notes } = tool.prepare({ root, report, home });
  if (skip) return { status: 'skipped', notes: [skip], findings: [] };
  try {
    // The working folder is the output folder: some tools read settings from it, and
    // the reviewed project must not be able to provide them.
    await exec(program, args, { cwd: out, env: tool.env });
    const sarif = withoutSnippets(JSON.parse(readFileSync(report, 'utf8')));
    writeJson(report, sarif);
    return { status: 'ok', notes, ...normalize(sarif, { tool: name, root, files }) };
  } catch (error) {
    rmSync(report, { force: true }); // may be half written, with quoted source
    return { status: 'failed', notes: [reason(error)], findings: [] };
  }
}

// files: the files of root, when git does not know them. find and exec are replaced in tests.
export async function scan({ root, home, out, files = gitFiles(root) }, { find = findProgram, exec = execute } = {}) {
  mkdirSync(out, { recursive: true });
  const names = Object.keys(TOOLS);
  const results = await Promise.all(names.map((name) => runTool(name, { root, home, out, files, find, exec })));
  const kept = dropRepeatedSecrets(Object.fromEntries(names.map((name, index) => [name, results[index].findings])));
  const silencers = (files ?? []).filter((file) => SILENCERS.test(file));
  const summary = {
    version: 1,
    out,
    tools: Object.fromEntries(names.map((name, index) => {
      const { findings, ...rest } = results[index];
      return [name, {
        ...rest,
        findings: Object.fromEntries(SEVERITIES.map((severity) => [severity, kept[name].filter((finding) => finding.severity === severity).length])),
        repeated: findings.length - kept[name].length,
      }];
    })),
    warnings: silencers.map((file) => `${jsonSchema.escapeUnsafeDiagnosticCharacters(file)} can hide results from a scanner; check what it excludes.`),
  };
  for (const name of names) {
    if (summary.tools[name].status === 'ok') writeJson(path.join(out, `${name}.findings.json`), kept[name]);
  }
  writeJson(path.join(out, 'scan.json'), summary);
  return { summary, findings: kept };
}

export function pendingDownloads(find = findProgram) {
  return Object.entries(TOOLS).filter(([name, tool]) => tool.download && find(name)).map(([name, { download }]) => ({ name, ...download }));
}

export async function update(home, { find = findProgram, exec = execute, fetch = globalThis.fetch } = {}) {
  ensureHome(home);
  const failed = [];
  for (const { name, what } of pendingDownloads(find)) {
    try {
      if (TOOLS[name].rulesUrl) {
        const response = await fetch(TOOLS[name].rulesUrl);
        const text = response.ok ? await response.text() : '';
        if (!/^rules:/m.test(text)) throw new Error(`no rules received (HTTP ${response.status})`);
        writeAtomic(semgrepRules(home), text);
      } else {
        await exec(find(name), TOOLS[name].downloadArgs(home), { cwd: home, env: TOOLS[name].env });
      }
    } catch (error) {
      failed.push(`${what}: ${reason(error)}`);
    }
  }
  return failed;
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true, options: { cwd: { type: 'string' }, out: { type: 'string' }, yes: { type: 'boolean' } },
  });
  if (positionals[0] === 'run') {
    const dossier = locate(values.cwd ?? process.cwd());
    if (!isSetUp(dossier)) throw new Error('this project has no dossier yet; run setup first');
    const stamp = new Date().toISOString().replace(/\..*/, '').replaceAll(':', '-');
    const out = path.resolve(values.out ?? path.join(dossier.privateDir, 'runs', `${stamp}-scan`));
    const { summary } = await scan({ root: dossier.root, home: dossier.home, out });
    console.log(JSON.stringify(summary, null, 2));
  } else if (positionals[0] === 'update') {
    const downloads = pendingDownloads();
    if (downloads.length === 0) {
      console.log('Nothing to download: neither Trivy nor Semgrep is installed.');
    } else if (!values.yes) {
      console.log(['This would download:', ...downloads.map(({ what, disk, hosts }) => `- ${what}, from ${hosts.join(' or ')} (about ${disk} on disk)`),
        'Nothing about the project is sent. Ask the user to approve this, then run the same command with --yes.'].join('\n'));
      process.exitCode = NOT_APPROVED;
    } else {
      const failed = await update(sepHome());
      if (failed.length > 0) throw new Error(`Not downloaded:\n${failed.map((line) => `- ${line}`).join('\n')}`);
      console.log(`Downloaded ${downloads.map(({ what }) => what).join(' and ')}.`);
    }
  } else {
    throw new Error('usage: scan.mjs run [--out <dir>] | update [--yes]');
  }
}

if (isMain(import.meta.url)) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
