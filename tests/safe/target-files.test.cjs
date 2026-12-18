// Source: https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/target-files.test.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: require paths; only the cases that use these helpers alone.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");
const test = require("node:test");

const crypto = require("node:crypto");
const { EXIT_SYMLINKS, SKIP_LINK, linkStop, readTarget, trackedLinks } = require("../../lib/safe/target-files.cjs");

// The tests must not read the git configuration of the machine that runs them.
// An empty file, not os.devNull: Git for Windows cannot read \\.\nul as a config file.
process.env.GIT_CONFIG_GLOBAL = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gitconfig-")), "config");
fs.writeFileSync(process.env.GIT_CONFIG_GLOBAL, "");
process.env.GIT_CONFIG_NOSYSTEM = "1";
process.env.GIT_CEILING_DIRECTORIES = os.tmpdir();

const WINDOWS = process.platform === "win32";
// A child that hangs on a FIFO is stopped at this time; the scripts take a few seconds.
const CLI_TIMEOUT_MS = 60000;
const CANARY = `CANARY-${process.pid}-7f3a`;
const CANARY_TEXT = `# Threat model ${CANARY}\n\nThe ${CANARY} session token must never be written to the log.\n`;
const node = (script, args, options = {}) => spawnSync(process.execPath, [path.join(__dirname, script), ...args], { encoding: "utf8", timeout: CLI_TIMEOUT_MS, ...options });
const git = (repo, ...args) => execFileSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false", ...args], { stdio: ["ignore", "pipe", "pipe"] }).toString("utf8");

function tempDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function mkfifo(file) {
  return !WINDOWS && spawnSync("mkfifo", [file]).status === 0;
}

/**
 * A hostile repository: links to a canary outside the repository (the threat model and an invariant document), a link
 * inside it, a link to a FIFO and to /dev/zero, a lockfile that is a link to a lockfile outside, a link that does not
 * resolve, and normal files. Returns { base, repo, outside, out }.
 */
function hostile(t) {
  if (WINDOWS) { t.skip("symbolic links, FIFOs, and /dev/zero"); return null; }
  const base = tempDir(t, "target-files-");
  const outside = path.join(base, "outside");
  const repo = path.join(base, "repo");
  fs.mkdirSync(outside);
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.mkdirSync(path.join(repo, "docs"));
  fs.writeFileSync(path.join(outside, "canary.md"), CANARY_TEXT);
  if (!mkfifo(path.join(outside, "fifo"))) { t.skip("this platform cannot create a FIFO"); return null; }
  fs.writeFileSync(path.join(outside, "package-lock.json"), JSON.stringify({ packages: { "": { name: "root", version: "1.0.0" },
    [`node_modules/${CANARY.toLowerCase()}`]: { version: "1.0.0", resolved: "https://registry.npmjs.org/x/-/x-1.0.0.tgz" } } }));
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export function handler(req) { return req.session.user; }\n");
  fs.writeFileSync(path.join(repo, "src", "other.js"), "export const inner = (session) => session.token;\n");
  fs.writeFileSync(path.join(repo, "package.json"), JSON.stringify({ name: "hostile", dependencies: {} }));
  fs.writeFileSync(path.join(repo, "README.md"), "# Hostile\n");
  fs.symlinkSync(path.join(outside, "canary.md"), path.join(repo, "THREAT-MODEL.md"));
  fs.symlinkSync(path.join(outside, "canary.md"), path.join(repo, "docs", "inv.md"));
  fs.symlinkSync("other.js", path.join(repo, "src", "in.js"));
  fs.symlinkSync(path.join(outside, "fifo"), path.join(repo, "routes.json"));
  fs.symlinkSync("/dev/zero", path.join(repo, "gateway.yaml"));
  fs.symlinkSync(path.join(outside, "package-lock.json"), path.join(repo, "package-lock.json"));
  fs.symlinkSync("missing.js", path.join(repo, "src", "gone.js"));
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "hostile");
  return { base, repo, outside, out: path.join(base, "out") };
}

test("trackedLinks lists git links only, and linkStop lists at most 50", (t) => {
  if (WINDOWS) return t.skip("symbolic links");
  const repo = tempDir(t, "target-links-");
  fs.writeFileSync(path.join(repo, "a.txt"), "a\n");
  fs.symlinkSync("a.txt", path.join(repo, "tracked"));
  git(repo, "init", "-q");
  git(repo, "add", "-A");
  fs.symlinkSync("a.txt", path.join(repo, "untracked"));
  assert.deepEqual(trackedLinks(repo), [{ path: "tracked", target: "a.txt", outside: false }]);
  assert.deepEqual(trackedLinks(path.join(repo, "nothing")), [], "not a git repository");
  const many = Array.from({ length: 52 }, (_, i) => ({ path: `l${i}`, target: "\u001b[31mx", outside: true }));
  const text = linkStop("tool", many);
  assert.match(text, /^ {2}and 2 more$/m);
  assert.ok(text.includes("l0 -> \\u001b[31mx  (outside the repository)"), "a control character is shown, not sent to the terminal");
  // A hostile repository cannot fill the context of the agent with one long path or target.
  const long = linkStop("tool", [{ path: "p".repeat(300), target: "t".repeat(200000), outside: true }]);
  assert.ok(long.includes(`  ${"p".repeat(200)}\u2026 -> ${"t".repeat(200)}\u2026  (outside the repository)`));
  assert.ok(long.length < 1500, `${long.length} characters`);
});

test("readTarget: a regular file, an oversize file, a FIFO, a directory, a device, a link with and without accept, a linked directory", (t) => {
  if (WINDOWS) return t.skip("symbolic links and FIFOs");
  const base = tempDir(t, "target-read-");
  const repo = path.join(base, "repo");
  fs.mkdirSync(path.join(repo, "dir"), { recursive: true });
  fs.writeFileSync(path.join(base, "secret.txt"), "secret\n");
  fs.writeFileSync(path.join(repo, "a.txt"), "hello\n");
  fs.writeFileSync(path.join(repo, "big.txt"), "x".repeat(11));
  if (!mkfifo(path.join(repo, "fifo"))) return t.skip("this platform cannot create a FIFO");
  fs.symlinkSync(path.join(base, "secret.txt"), path.join(repo, "out.txt"));
  fs.symlinkSync("missing", path.join(repo, "dangling"));
  fs.symlinkSync("fifo", path.join(repo, "to-fifo"));
  fs.symlinkSync("/dev/zero", path.join(repo, "zero"));
  fs.symlinkSync(base, path.join(repo, "up"));
  const read = (rel, acceptLinks = false) => { const r = readTarget(repo, rel, { maxBytes: 10, acceptLinks }); return r.text !== undefined ? r.text : r.skip; };
  assert.equal(read("a.txt"), "hello\n");
  assert.equal(read("big.txt"), "larger than 10 bytes");
  assert.equal(read("fifo"), "not a regular file");
  assert.equal(read("dir"), "not a regular file");
  assert.equal(read("nothing"), "not found");
  assert.equal(read("../secret.txt"), "outside the repository");
  assert.equal(read(path.join(base, "secret.txt")), "outside the repository");
  assert.equal(read("out.txt"), SKIP_LINK);
  assert.equal(read("out.txt", true), "secret\n");
  assert.equal(read("dangling"), SKIP_LINK);
  assert.equal(read("dangling", true), "symbolic link that does not resolve");
  assert.equal(read("to-fifo", true), "not a regular file", "never bypassable");
  assert.equal(read("zero", true), "not a regular file", "never bypassable");
  assert.equal(read("up/secret.txt"), `in a directory that is a ${SKIP_LINK}`);
  assert.equal(read("up/secret.txt", true), "secret\n");
  assert.deepEqual(readTarget(repo, "a.txt", { maxBytes: 10 }), { text: "hello\n" });
  assert.throws(() => readTarget(repo, "a.txt", {}), /maxBytes/);
});

test("readTarget without O_NOFOLLOW reads a regular file, also when lstat reports dev 0n (#240)", (t) => {
  const base = tempDir(t, "target-identity-");
  fs.writeFileSync(path.join(base, "a.txt"), "hello\n");
  // fs without the two open flags, as on Windows. With ZERO_DEV, lstat and stat report dev 0n, as Node 22.14 on Windows.
  const preload = path.join(base, "identity-fs.cjs");
  fs.writeFileSync(preload, [
    'const Module = require("node:module");', 'const realFs = require("node:fs");', "const constants = Object.assign({}, realFs.constants);",
    "delete constants.O_NOFOLLOW;", "delete constants.O_NONBLOCK;", "const limitedFs = Object.create(realFs);",
    'Object.defineProperty(limitedFs, "constants", { value: Object.freeze(constants), enumerable: true });',
    'if (process.env.ZERO_DEV) for (const name of ["lstatSync", "statSync"]) limitedFs[name] = (...args) => Object.assign(realFs[name](...args), { dev: 0n });',
    // FSTAT_CHANGE: the open descriptor reports another birth time (a swap) or no file ID.
    'if (process.env.FSTAT_CHANGE) limitedFs.fstatSync = (...args) => Object.assign(realFs.fstatSync(...args), process.env.FSTAT_CHANGE === "ino" ? { ino: 0n } : { birthtimeNs: 1n });',
    "const load = Module._load;",
    'Module._load = function (request, ...rest) { return request === "fs" || request === "node:fs" ? limitedFs : load.call(this, request, ...rest); };',
  ].join("\n"));
  const code = `const t = require(${JSON.stringify(path.join(__dirname, "../../lib/safe/target-files.cjs"))}); const fs = require("fs");
    const x = t.readTarget(${JSON.stringify(base)}, "a.txt", { maxBytes: 100 });
    console.log(JSON.stringify([typeof fs.constants.O_NOFOLLOW, fs.lstatSync(${JSON.stringify(path.join(base, "a.txt"))}, { bigint: true }).dev === 0n, x.text !== undefined ? x.text : x.skip]));`;
  for (const zeroDev of [false, true]) {
    const env = { ...process.env, ZERO_DEV: zeroDev ? "1" : "" };
    const result = spawnSync(process.execPath, ["--require", preload, "-e", code], { encoding: "utf8", timeout: CLI_TIMEOUT_MS, env });
    const [noFollow, devZero, text] = JSON.parse(result.stdout);
    assert.deepEqual([noFollow, text], ["undefined", "hello\n"], result.stderr);
    if (zeroDev) assert.equal(devZero, true);
  }
  for (const [change, reason] of [["birth", "changed while it was opened"], ["ino", "on a file system that reports no file ID"]]) {
    const result = spawnSync(process.execPath, ["--require", preload, "-e", code], { encoding: "utf8", timeout: CLI_TIMEOUT_MS, env: { ...process.env, FSTAT_CHANGE: change } });
    assert.equal(JSON.parse(result.stdout)[2], reason, result.stderr);
  }
});
