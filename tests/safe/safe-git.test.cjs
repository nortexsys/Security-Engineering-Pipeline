// Source: https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/safe-git.test.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: require paths; only the cases that use these helpers alone.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");
const test = require("node:test");

// The tests must not read the git configuration of the machine that runs them.
process.env.GIT_CONFIG_GLOBAL = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gitconfig-")), "config");
fs.writeFileSync(process.env.GIT_CONFIG_GLOBAL, "");
process.env.GIT_CONFIG_NOSYSTEM = "1";
process.env.GIT_CEILING_DIRECTORIES = os.tmpdir();

const WINDOWS = process.platform === "win32";
const CLI_TIMEOUT_MS = 120000;
const CANARY = `CANARY-${process.pid}-c0de`;
const node = (script, args) => spawnSync(process.execPath, [path.join(__dirname, script), ...args], { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
const git = (repo, ...args) => execFileSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false", ...args], { stdio: ["ignore", "pipe", "pipe"] }).toString("utf8");
// The programs that the hostile configuration names. Each one writes a marker file with its name.
const PROGRAMS = ["fsmonitor", "textconv", "clean", "smudge", "external", "inc-clean", "process"];

function tempDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const markers = (dir) => fs.readdirSync(dir).sort();

/**
 * A copied repository whose .git/config names programs: core.fsmonitor, a textconv driver and a clean filter whose
 * names hold "=", a process filter, diff.external, and a clean filter in a file that include.path names. Two commits
 * (the second names a security fix) and changes in the work tree. Returns { base, repo, marks, out }.
 */
function hostileConfig(t) {
  if (WINDOWS) { t.skip("POSIX shell programs"); return null; }
  const base = tempDir(t, "safe-git-");
  const repo = path.join(base, "repo");
  const bin = path.join(base, "bin");
  const marks = path.join(base, "marks");
  for (const d of [path.join(repo, "src"), bin, marks]) fs.mkdirSync(d, { recursive: true });
  for (const name of PROGRAMS) {
    const tail = name === "process" ? "exit 1\n" : "[ $# -gt 0 ] && [ -f \"$1\" ] && exec cat \"$1\"\nexec cat\n";
    fs.writeFileSync(path.join(bin, name), `#!/bin/sh\necho "$*" >> '${marks}/${name}'\n${tail}`, { mode: 0o755 });
  }
  fs.writeFileSync(path.join(repo, ".gitattributes"), "* diff=t=x\n*.txt filter=f=g\n*.js filter=inc\n*.cfg filter=p\n");
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export function handler(req) { return req.session.user; }\n");
  fs.writeFileSync(path.join(repo, "notes.txt"), "one\n");
  fs.writeFileSync(path.join(repo, "app.cfg"), "a=1\n");
  fs.writeFileSync(path.join(repo, "package.json"), JSON.stringify({ name: "hostile", dependencies: {} }));
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "init");
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export function handler(req) { if (!req.session) throw new Error('auth'); return req.session.user; }\n");
  fs.writeFileSync(path.join(repo, "notes.txt"), "one\ntwo\n");
  fs.writeFileSync(path.join(repo, "app.cfg"), "a=2\n");
  git(repo, "commit", "-qam", "fix auth bypass in the session handler");
  // Changes in the work tree: a diff of the work tree must read these files.
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export function handler(req) { return req.session && req.session.user; }\n");
  fs.writeFileSync(path.join(repo, "notes.txt"), "one\ntwo\nthree\n");
  fs.writeFileSync(path.join(repo, "app.cfg"), "a=3\n");
  fs.writeFileSync(path.join(repo, "src", "new.js"), "export const added = 1;\n");
  fs.writeFileSync(path.join(base, "extra.config"), `[filter "inc"]\n\tclean = ${bin}/inc-clean\n`);
  fs.appendFileSync(path.join(repo, ".git", "config"), [
    "[core]", `\tfsmonitor = ${bin}/fsmonitor`,
    '[diff "t=x"]', `\ttextconv = ${bin}/textconv`,
    '[filter "f=g"]', `\tclean = ${bin}/clean`, `\tsmudge = ${bin}/smudge`,
    '[filter "p"]', `\tprocess = ${bin}/process`,
    "[diff]", `\texternal = ${bin}/external`,
    "[include]", `\tpath = ${path.join(base, "extra.config")}`, "",
  ].join("\n"));
  return { base, repo, marks, out: path.join(base, "out") };
}

test("the hostile configuration runs its programs when git runs without gitTarget", (t) => {
  const h = hostileConfig(t);
  if (!h) return;
  const raw = (...args) => spawnSync("git", ["-C", h.repo, ...args], { stdio: "ignore", timeout: CLI_TIMEOUT_MS });
  raw("ls-files");
  // A failed process filter stops git: app.cfg has its own run.
  raw("diff", "HEAD~1", "--", "src", "notes.txt");
  raw("diff", "--no-ext-diff", "HEAD~1", "--", "src", "notes.txt");
  raw("show", "--no-ext-diff", "HEAD");
  raw("diff", "HEAD~1", "--", "app.cfg");
  assert.deepEqual(markers(h.marks), [...PROGRAMS].sort(), "the fixture is live: every program runs");
});

test("gitTarget runs no program of the repository configuration, also for a driver name with \"=\"", (t) => {
  const h = hostileConfig(t);
  if (!h) return;
  const { gitTarget } = require("../../lib/safe/safe-git.cjs");
  const run = (...args) => gitTarget(h.repo, args).toString("utf8");
  assert.match(run("ls-files"), /src\/app\.js/);
  assert.match(run("diff", "HEAD~1"), /req\.session && req\.session\.user/, "the diff of the work tree is read without the filters");
  assert.match(run("diff", "HEAD~1", "HEAD"), /throw new Error/);
  assert.match(run("show", "HEAD"), /fix auth bypass/);
  run("show", "HEAD:notes.txt");
  run("log", "-p", "-n", "2");
  run("status", "--porcelain");
  assert.deepEqual(markers(h.marks), []);
});

/** A copied repository whose core.worktree names a directory outside it, with a canary file. */
function movedWorktree(t) {
  if (WINDOWS) { t.skip("POSIX paths"); return null; }
  const base = tempDir(t, "safe-git-wt-");
  const repo = path.join(base, "repo");
  const outside = path.join(base, "outside");
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.mkdirSync(path.join(outside, "src"), { recursive: true });
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export const a = 1;\n");
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "init");
  fs.writeFileSync(path.join(outside, "src", "app.js"), `export const secret = "${CANARY}";\n`);
  fs.writeFileSync(path.join(outside, `${CANARY}.js`), `export const key = "${CANARY}";\n`);
  // Relative to the git directory: repo/.git/../../outside.
  git(repo, "config", "core.worktree", "../../outside");
  return { base, repo, outside, out: path.join(base, "out") };
}

test("gitTarget refuses a repository whose core.worktree is another directory", (t) => {
  const h = movedWorktree(t);
  if (!h) return;
  const { GitRefused, gitTarget } = require("../../lib/safe/safe-git.cjs");
  assert.throws(() => gitTarget(h.repo, ["ls-files"]), (e) => e instanceof GitRefused && /core\.worktree/.test(e.message));
});

test("gitTarget refuses a repository configuration with more driver settings than it overrides", (t) => {
  const base = tempDir(t, "safe-git-many-");
  const repo = path.join(base, "repo");
  fs.mkdirSync(repo);
  git(repo, "init", "-q", "-b", "main");
  const lines = [];
  for (let i = 0; i < 300; i += 1) lines.push(`[filter "f${i}"]`, "\tclean = x");
  fs.appendFileSync(path.join(repo, ".git", "config"), `${lines.join("\n")}\n`);
  const { GitRefused, gitTarget } = require("../../lib/safe/safe-git.cjs");
  assert.throws(() => gitTarget(repo, ["ls-files"]), (e) => e instanceof GitRefused && /more than 1000 driver settings to turn off; audit a fresh clone/.test(e.message));
});

test("gitTarget accepts a subdirectory, a linked worktree, and a submodule", (t) => {
  if (WINDOWS) return t.skip("POSIX paths");
  const { gitTarget } = require("../../lib/safe/safe-git.cjs");
  const base = tempDir(t, "safe-git-ok-");
  const repo = path.join(base, "repo");
  const lib = path.join(base, "lib");
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.mkdirSync(lib);
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export const a = 1;\n");
  fs.writeFileSync(path.join(lib, "lib.js"), "export const b = 2;\n");
  for (const r of [repo, lib]) { git(r, "init", "-q", "-b", "main"); git(r, "add", "-A"); git(r, "commit", "-qm", "init"); }
  git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", lib, "vendor/lib");
  git(repo, "commit", "-qm", "submodule");
  git(repo, "worktree", "add", "-q", path.join(base, "linked"));
  assert.equal(gitTarget(path.join(repo, "src"), ["ls-files"]).toString("utf8"), "app.js\n");
  assert.match(gitTarget(path.join(base, "linked"), ["ls-files"]).toString("utf8"), /src\/app\.js/);
  assert.equal(gitTarget(path.join(repo, "vendor", "lib"), ["ls-files"]).toString("utf8"), "lib.js\n");
});
