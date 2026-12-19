// The three ways to review a case: a short prompt, the original skill, and this plugin.
//
// Adapted from https://github.com/cloudflare/security-audit-skill
//   bench/arms.py, bench/run.py, bench/runner.py and bench/judge.py
//   at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: rewritten in Node.js. The two prompts are read from the original files.
//
// Development only. The plugin itself never starts a model from a script.

import { execFileSync, spawn } from 'node:child_process';
import { createWriteStream, existsSync, mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { decide } from '../../lib/diff-review/gate.mjs';
import { createDossier, locate } from '../../lib/dossier/dossier.mjs';
import { PLUGIN_ROOT } from '../../lib/paths.mjs';
import { git } from './cases.mjs';

const SKILL = path.join(PLUGIN_ROOT, 'upstream', 'security-audit-skill');
const DIFF_REVIEW = path.join(SKILL, 'skills', 'security-audit', 'diff-review');
const MAX_DIFF = 160_000;
export const ARMS = ['control', 'original', 'ours'];

// A prompt of the original harness: NAME = """...""" in a Python file.
export function upstreamPrompt(file, name) {
  const source = readFileSync(path.join(SKILL, 'bench', file), 'utf8').replaceAll('\r\n', '\n');
  const found = new RegExp(`^${name} = """([\\s\\S]*?)"""`, 'm').exec(source);
  if (!found) throw new Error(`no ${name} in ${file}`);
  return found[1];
}

// The JSON object of a reply that has a list of the given name, or null.
export function parseReply(text, list = 'findings') {
  const fenced = /```(?:json)?\s*\n([\s\S]*?)\n```/.exec(text)?.[1];
  for (const candidate of [text, fenced, text.slice(text.indexOf('{'), text.lastIndexOf('}') + 1)]) {
    try {
      const value = JSON.parse(candidate);
      if (Array.isArray(value?.[list])) return value;
    } catch { /* the next candidate */ }
  }
  return null;
}

// Variables of an enclosing session must not reach the sessions of the benchmark.
function sessionEnv(extra) {
  const env = { ...process.env, CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS: '1800000', GIT_TERMINAL_PROMPT: '0', ...extra };
  for (const name of Object.keys(env)) {
    if (/^(CLAUDECODE|CLAUDE_PID|CLAUDE_EFFORT|CLAUDE_CODE_(CHILD_SESSION|SESSION_ID|SESSION_ATTENDED|MESSAGING_\w+|ENTRYPOINT|EXECPATH))$/.test(name)) delete env[name];
  }
  return env;
}

// One headless session. Returns { status, text, session, usd, seconds, usage }.
export function session(prompt, { cwd, out, model, args, env = {}, timeoutMs = 30 * 60_000 }) {
  return new Promise((resolve) => {
    const started = Date.now();
    const child = spawn('claude', ['-p', '--model', model, '--output-format', 'stream-json', '--verbose', '--strict-mcp-config', '--max-budget-usd', '3', ...args], {
      cwd, env: sessionEnv(env), stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
    });
    child.stdout.pipe(createWriteStream(`${out}.jsonl`));
    child.stderr.pipe(createWriteStream(`${out}.err`));
    let rest = '';
    let last = null;
    let id = null;
    child.stdout.setEncoding('utf8').on('data', (chunk) => {
      const lines = (rest + chunk).split('\n');
      rest = lines.pop();
      for (const line of lines) {
        try {
          const event = JSON.parse(line);
          id ??= event.session_id ?? null;
          if (event.type === 'result') last = event;
        } catch { /* not an event */ }
      }
    });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, timeoutMs);
    const finish = (error) => {
      clearTimeout(timer);
      const ok = last?.subtype === 'success' && !last.is_error;
      resolve({
        status: timedOut ? 'timeout' : ok ? 'ok' : 'error', text: last?.result ?? '', structured: last?.structured_output,
        error: error?.message ?? (ok ? undefined : last?.result ?? last?.subtype ?? 'no result'),
        session: id, usd: last?.total_cost_usd ?? 0, seconds: Math.round((Date.now() - started) / 1000), usage: last?.modelUsage ?? {},
      });
    };
    child.on('error', finish);
    child.on('close', () => finish());
    child.stdin.on('error', () => {});
    child.stdin.end(prompt);
  });
}

const READ_ONLY = ['--safe-mode', '--tools', 'Read,Grep,Glob', '--disable-slash-commands', '--no-session-persistence'];
const serious = ({ severity, confidence }) => ['critical', 'high'].includes(severity) && ['high', 'medium'].includes(confidence);

async function control({ workspace, dir, model, run }) {
  const diff = git(['diff', '--no-color', '--no-ext-diff', 'base', 'head'], { cwd: workspace });
  const change = diff.length > MAX_DIFF ? `${diff.slice(0, MAX_DIFF)}\n[diff truncated]\n` : diff;
  const prompt = `${upstreamPrompt('arms.py', 'CONTROL_PROMPT')}\nThe change (\`git diff base head\`):\n\n${change}`;
  const made = await run(prompt, { cwd: workspace, out: path.join(dir, 'session'), model, args: READ_ONLY });
  const findings = parseReply(made.text)?.findings.map((finding) => ({ ...finding, blocking: serious(finding) }));
  return { sessions: [made], findings };
}

async function original({ workspace, dir, model, run }) {
  const file = (name) => path.join(dir, name);
  const script = (name, args) => execFileSync(process.execPath, [path.join(DIFF_REVIEW, name), ...args], { cwd: workspace, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  script('build-packet.cjs', ['--repo', workspace, '--base', 'base', '--head', 'head', '--out', file('packet.md'), '--meta', file('meta.json')]);
  const made = await run(readFileSync(file('packet.md'), 'utf8'), { cwd: workspace, out: file('session'), model, args: READ_ONLY });
  writeFileSync(file('output.txt'), made.text);
  let error;
  try {
    script('gate.cjs', ['--input', file('output.txt'), '--meta', file('meta.json'), '--repo', workspace, '--json', file('gate.json'), '--fail-on', 'high', '--min-confidence', 'medium']);
  } catch (failure) {
    // 1: a finding blocks. 4: none blocks, and the packet did not hold the whole change.
    if (![1, 4].includes(failure.status)) error = `gate: ${failure.stderr ?? failure.message}`.slice(0, 500);
  }
  const report = !error && existsSync(file('gate.json')) ? JSON.parse(readFileSync(file('gate.json'), 'utf8')) : null;
  return { sessions: [made], error, findings: report && [...report.findings, ...(report.hidden ?? []).map((finding) => ({ ...finding, hidden: true }))] };
}

// The skill as a user runs it after `setup`: the first turn shows the estimate and the second one approves it.
async function ours({ workspace, dir, model, run, cache }) {
  const home = path.join(dir, 'home');
  mkdirSync(home, { recursive: true });
  if (cache) symlinkSync(cache, path.join(home, 'cache'), 'junction');
  createDossier(locate(workspace, home), { visibility: 'private' }); // what `setup` does; there is no threat model
  const lib = path.join(PLUGIN_ROOT, 'lib').split(path.sep).join('/');
  const args = [
    '--plugin-dir', PLUGIN_ROOT, '--setting-sources', 'project', '--permission-mode', 'default',
    '--allowedTools', `Bash(node "${lib}/review-changes.mjs" *)`, `Bash(node "${lib}/audit.mjs" *)`, 'Read', 'Grep', 'Glob', 'Agent',
    '--disallowedTools', 'Write', 'Edit', 'NotebookEdit', 'WebFetch', 'WebSearch',
  ];
  const options = { cwd: workspace, model, env: { SEP_HOME: home } };
  const asked = await run('/security-engineering-pipeline:review-changes --base main', { ...options, args, out: path.join(dir, 'ask') });
  if (asked.status !== 'ok') return { sessions: [asked], findings: null };
  const made = await run('Yes, start the review now.', { ...options, args: [...args, '--resume', asked.session], out: path.join(dir, 'session') });
  const review = reviewOf(home);
  return { sessions: resumed(asked, made), findings: review && reported(review), gaps: review?.gaps };
}

// A session that resumes another one states the cost of both.
export const resumed = (first, second) => (second.usd >= first.usd ? [{ ...first, usd: 0, usage: {} }, second] : [first, second]);

function reviewOf(home) {
  const projects = path.join(home, 'projects');
  const list = (dir) => (existsSync(dir) ? readdirSync(dir).map((name) => path.join(dir, name)) : []);
  const files = list(projects).flatMap((project) => list(path.join(project, 'runs'))).map((dir) => path.join(dir, 'review.json')).filter(existsSync);
  return files.length === 0 ? null : JSON.parse(readFileSync(files.sort().at(-1), 'utf8'));
}

// What the report presents as a finding. One that the verifier refuted is listed apart.
export const reported = (review) => decide(review).open.map(({ finding, blocks }) => ({ ...finding, blocking: blocks }));

const REVIEW = { control, original, ours };

// The account reached its limit, or the API cannot be reached. This says nothing about the arm.
export const limited = ({ error, text }) => /hit your .{0,30}limit|out of usage credits|\bAPI Error\b|\bENOTFOUND\b/i.test(`${error ?? ''} ${text ?? ''}`);

export async function reviewCase(arm, options) {
  const { sessions, findings, error, gaps } = await REVIEW[arm](options);
  const failed = sessions.find(({ status }) => status !== 'ok');
  return { arm, status: failed?.status ?? (findings ? 'ok' : 'invalid'), error: error ?? failed?.error, findings: findings ?? [], gaps, limited: sessions.some((made) => made.status !== 'ok' && limited(made)), ...totals(sessions) };
}

export const totals = (sessions) => ({
  usd: sessions.reduce((sum, { usd }) => sum + usd, 0),
  seconds: sessions.reduce((sum, { seconds }) => sum + seconds, 0),
  usage: sessions.flatMap(({ usage }) => Object.entries(usage).map(([model, value]) => ({ model, ...value }))),
});

const VERDICTS = {
  type: 'object', required: ['verdicts'], additionalProperties: false,
  properties: {
    verdicts: {
      type: 'array',
      items: {
        type: 'object', required: ['index', 'verdict', 'reason'], additionalProperties: false,
        properties: { index: { type: 'integer' }, verdict: { type: 'string', enum: ['full', 'partial', 'none'] }, reason: { type: 'string' } },
      },
    },
  },
};
const TRUTH = ['summary', 'detail', 'attacker', 'impact', 'must_identify', 'locations'];
const FIELDS = ['title', 'severity', 'category', 'file', 'line', 'attacker', 'path', 'missing_control', 'impact', 'fix'];
const pick = (value, keys) => Object.fromEntries(keys.map((key) => [key, value[key]]));

// Does a finding state the known defect? The prompt does not name the arm.
export async function grade(item, findings, { dir, model, run = session }) {
  const truth = { ...pick(item.truth, TRUTH), weakness: item.advisory?.cwe };
  const rows = findings.map((finding, index) => ({ index, ...pick(finding, FIELDS) }));
  const prompt = upstreamPrompt('judge.py', 'PROMPT').replace('{truth}', () => JSON.stringify(truth, null, 1)).replace('{findings}', () => JSON.stringify(rows, null, 1));
  const cwd = path.join(dir, 'judge');
  mkdirSync(cwd, { recursive: true });
  const args = ['--safe-mode', '--tools', '', '--disable-slash-commands', '--no-session-persistence', '--json-schema', JSON.stringify(VERDICTS)];
  const made = await run(prompt, { cwd, out: path.join(dir, 'judge-session'), model, args });
  const verdicts = (made.structured ?? parseReply(made.text, 'verdicts'))?.verdicts ?? [];
  const complete = findings.every((_, index) => verdicts.some((verdict) => verdict.index === index));
  return { status: complete ? 'ok' : 'error', limited: !complete && limited(made), verdicts, ...totals([made]) };
}
