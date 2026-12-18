// Picks the attack classes and the framework defaults for the files of a unit. The
// text and the signals that select it are in skills/audit/references/*.md.
//
// Source: https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/{attack-classes,framework-defaults}.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: one ES module; reads the catalogs from our folder, without their attribution
// line; companionSection can add catalogs that the planner asks for; the lifecycle
// classes and the prompt parts are left out.

import fs from 'node:fs';
import path from 'node:path';
import { PLUGIN_ROOT } from './paths.mjs';

export const REFERENCES = path.join(PLUGIN_ROOT, 'skills', 'audit', 'references');

// The text of a catalog without the attribution comment on its first line.
const readCatalog = (dir, file) => fs.readFileSync(path.join(dir, file), "utf8").replaceAll("\r\n", "\n").replace(/^<!--[^\n]*-->\n/, "");

// The ordinary classes of ATTACK-CLASSES.md that every reviewer applies.
export const ORDINARY = Object.freeze([["ATTACK-CLASSES.md", [
  "Injection", "Access control", "Resource and file handling", "Cryptography and secrets", "Business logic",
  "Feature abuse and data leakage", "Chained vulnerabilities and trust boundaries", "Absent and uneven controls",
]]]);

// The companion class files. The signals that select each file and each of its sections are in the file itself
// (companionParts reads them); in case of the same score, the file that comes first here wins.
export const COMPANION_FILES = Object.freeze([
  "WEB-PROTOCOL-AND-AUTH.md", "RESOURCE-EXHAUSTION-AND-AVAILABILITY.md", "MEMORY-SAFETY-AND-BINARY.md", "PROTOCOLS-RPC-AND-MESSAGING.md",
  "CLOUD-AND-DEPLOYMENT.md", "CLIENT-SIDE.md", "AI-AND-LLM.md", "SUPPLY-CHAIN-AND-RELEASE.md", "DATA-ISOLATION-AND-LIFECYCLE.md",
  "DESKTOP-MOBILE-AND-LOCAL-IPC.md",
]);
// A unit gets at most `files` companion files, each with a score of at least `threshold`, and from each file at most
// `sections` attack-class sections. One word counts at most `perWord` times; each path that matches counts `pathWeight`,
// for at most `paths` paths. The whole companion text of one packet is at most `bytes`.
// A "More" block (a block of "More attack classes" of a chosen companion file, or a "More to check" bullet of
// MORE_FILE) is chosen when the code uses at least `moreWords` of its words: at most `more` from each file, and at most
// `moreBytes` of the `bytes` for all of them.
export const COMPANION_LIMITS = Object.freeze({ files: 2, sections: 2, bytes: 6144, threshold: 12, perWord: 8, pathWeight: 4, paths: 4, more: 2, moreWords: 2, moreBytes: 1536 });
// The ordinary class file. Its "More to check" bullets are not in ORDINARY; each has its own Signals: line.
export const MORE_FILE = "ATTACK-CLASSES.md";
// The signal lines of a companion file. Each holds terms that ", " separates.
// - `Signals:` under the title: the terms of the code that select the file. A term is a regular expression without
//   case; a term that starts with a letter, a digit, or `_` matches only at the start of a word, and a term that
//   starts with `*` (which is not part of it) also inside a word.
// - `Path signals:` under the title: regular expressions without case for the paths of the files of the unit.
// - `Signals:` under the heading of each attack-class section: the words that select the section. A word matches each
//   word of the code that starts with it; the code is split at camelCase, `_`, and other signs, and a word with `_`
//   or camelCase also matches as one word (`innerHTML` gives `inner`, `html`, `inner_html`, and `innerhtml`).
// - `Signals:` under the title of each block of "More attack classes", and indented under each bullet of a
//   "More to check" block of MORE_FILE: the words that select that block, in the same form.
const SIGNAL_LINE = /^(Signals|Path signals): ?(.*)$/;
const terms = (line) => line.split(", ").map((t) => t.trim()).filter(Boolean);

const isBoldStart = (line) => /^\*\*[^*]+\*\*/.test(line);

/** One block of a class file, by name. Throws when the name is not in the file: the lists above must follow the files. */
function classBlock(text, name, file) {
  const lines = text.split("\n");
  if (name.startsWith("## ")) {
    const start = lines.findIndex((l) => l.trim() === name);
    if (start < 0) throw new Error(`${file}: no section ${name}`);
    const end = lines.findIndex((l, i) => i > start && l.startsWith("## "));
    // The signal lines select a section or a block for a packet; they are not part of the class.
    return lines.slice(start, end < 0 ? lines.length : end).filter((l) => !SIGNAL_LINE.test(l.trim())).join("\n").trim();
  }
  const bold = lines.findIndex((l) => l.startsWith(`**${name}**`));
  if (bold >= 0) {
    const end = lines.findIndex((l, i) => i > bold && (isBoldStart(l) || l.startsWith("## ")));
    // The agent-role note of six-phase is not part of the class.
    const block = lines.slice(bold, end < 0 ? lines.length : end).filter((l) => !SIGNAL_LINE.test(l.trim())).join("\n").trim();
    return block.replace(/^(\*\*[^*]+\*\*) \(subagent_type: `[a-z]+`\)/, "$1");
  }
  const bullet = lines.find((l) => l.trim().startsWith(`- **${name}**`));
  if (bullet) return bullet.trim();
  throw new Error(`${file}: no block ${name}`);
}

/** The blocks of a list, as one markdown text with a heading for each file. */
export function render(list, dir = REFERENCES) {
  const out = [];
  for (const [file, names] of list) {
    const text = readCatalog(dir, file);
    out.push(`### From ${file}`, "");
    for (const name of names) out.push(classBlock(text, name, file).replace(/^## /, "#### "), "");
  }
  return out.join("\n").trim();
}

const companionCache = new Map();

/** The words of the Signals: line at `lines[i]` (indented or not), or a throw that names the block. */
function blockWords(lines, i, file, name) {
  const match = SIGNAL_LINE.exec((lines[i] || "").trim());
  const list = match && match[1] === "Signals" ? terms(match[2]) : [];
  if (!list.length) throw new Error(`${file}: the block ${name} has no Signals: line with words under it`);
  return list;
}

/** The blocks of the "More attack classes" section of a companion file: [{ name, text, words }]. */
function moreBlocks(lines, file) {
  const start = lines.findIndex((l) => l.startsWith("## More attack classes"));
  if (start < 0) return [];
  const end = lines.findIndex((l, i) => i > start && l.startsWith("## "));
  const out = [];
  for (let i = start + 1; i < (end < 0 ? lines.length : end); i += 1) {
    if (!isBoldStart(lines[i])) continue;
    const name = /^\*\*([^*]+)\*\*/.exec(lines[i])[1];
    const words = blockWords(lines, i + 1, file, name);
    const stop = lines.findIndex((l, j) => j > i && (isBoldStart(l) || l.startsWith("## ")));
    const text = lines.slice(i, stop < 0 ? lines.length : stop).filter((l) => !SIGNAL_LINE.test(l.trim())).join("\n").trim();
    out.push({ name, text, words });
  }
  return out;
}

const moreCache = new Map();

/**
 * The "More to check" bullets of MORE_FILE: [{ name, group, text, words }], in the order of the file. Read once for each
 * skill directory. Throws when a bullet has no Signals: line.
 */
export function moreChecks(dir = REFERENCES) {
  if (moreCache.has(dir)) return moreCache.get(dir);
  const lines = readCatalog(dir, MORE_FILE).split("\n");
  const out = [];
  let group = null;
  lines.forEach((l, i) => {
    if (isBoldStart(l) || l.startsWith("## ")) group = (/^\*\*More to check: ([^*]+)\*\*/.exec(l) || [])[1] || null;
    else if (group && l.startsWith("- **")) {
      const name = /^- \*\*([^*]+)\*\*/.exec(l)[1];
      out.push({ name, group, text: l.trim(), words: blockWords(lines, i + 1, MORE_FILE, name) });
    }
  });
  moreCache.set(dir, out);
  return out;
}

/**
 * The parts of each companion file that a unit packet can hold: the signals of the file, the core discipline, each
 * attack-class section with its words, each block of "More attack classes" with its words, and the validation rules.
 * Read once for each skill directory. Throws when a signal line is missing or has no term.
 */
export function companionParts(dir = REFERENCES) {
  if (companionCache.has(dir)) return companionCache.get(dir);
  const parts = new Map();
  for (const file of COMPANION_FILES) {
    const text = readCatalog(dir, file);
    const lines = text.split("\n");
    // The signal lines of the file are the lines after its title.
    const line = (name) => {
      const found = lines.slice(1).find((l, i) => i < 3 && SIGNAL_LINE.test(l) && SIGNAL_LINE.exec(l)[1] === name);
      const list = found ? terms(SIGNAL_LINE.exec(found)[2]) : [];
      if (!list.length) throw new Error(`${file}: no ${name}: line with terms under the title`);
      return list;
    };
    const words = new RegExp(`(?:${line("Signals").map((t) => (t.startsWith("*") ? t.slice(1) : /^\w/.test(t) ? `\\b${t}` : t)).join("|")})`, "gi");
    const paths = new RegExp(`(?:${line("Path signals").join("|")})`, "i");
    const headings = lines.filter((l) => l.startsWith("## ")).map((l) => l.trim());
    const core = headings.find((h) => h.startsWith("## Core discipline"));
    const rules = headings.find((h) => h.startsWith("## Validation rules"));
    if (!core || !rules) throw new Error(`${file}: no Core discipline or Validation rules section`);
    const sections = headings.filter((h) => /classes \(subagent_type/.test(h) && !h.startsWith("## More attack classes")).map((h) => {
      const name = h.replace(/^## /, "").replace(/ \([^)]*\)$/, "");
      const next = lines[lines.findIndex((l) => l.trim() === h) + 1] || "";
      const match = SIGNAL_LINE.exec(next);
      const list = match && match[1] === "Signals" ? terms(match[2]) : [];
      if (!list.length) throw new Error(`${file}: the section ${name} has no Signals: line with words under its heading`);
      return { name, text: classBlock(text, h, file), words: list };
    });
    parts.set(file, { words, paths, core: classBlock(text, core, file), rules: classBlock(text, rules, file), sections, more: moreBlocks(lines, file) });
  }
  companionCache.set(dir, parts);
  return parts;
}

/** The score of each companion file for the files of one unit ([{ path, text }]), highest first. */
function companionScores(files, dir = REFERENCES) {
  const text = files.map((f) => f.text).join("\n");
  const parts = companionParts(dir);
  return COMPANION_FILES.map((file, order) => {
    const { words, paths } = parts.get(file);
    const counts = new Map();
    for (const m of text.match(words) || []) counts.set(m.toLowerCase(), (counts.get(m.toLowerCase()) || 0) + 1);
    const top = [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    const pathHits = Math.min(files.filter((f) => paths.test(f.path)).length, COMPANION_LIMITS.paths);
    const score = top.reduce((n, [, c]) => n + Math.min(c, COMPANION_LIMITS.perWord), 0) + pathHits * COMPANION_LIMITS.pathWeight;
    return { file, order, score, words: top.slice(0, 3).map(([w, c]) => `${w} ${c}`), paths: pathHits };
  }).sort((a, b) => b.score - a.score || a.order - b.order);
}

/** The words of the code of a unit with their counts: each word, and the parts of a word with `_` or camelCase. */
function codeWords(files) {
  const counts = new Map();
  for (const f of files) {
    for (const raw of `${f.path}\n${f.text}`.match(/[A-Za-z0-9_]+/g) || []) {
      const token = raw.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
      const parts = token.split("_").filter(Boolean);
      const words = new Set(parts.length > 1 ? [token.replace(/^_+|_+$/g, ""), raw.toLowerCase().replace(/^_+|_+$/g, ""), ...parts] : parts);
      for (const w of words) counts.set(w, (counts.get(w) || 0) + 1);
    }
  }
  return counts;
}

// What a reviewer does with the `confirmed` and `needs_validation` of a class file, for each kind of packet.
const OPEN_FACT = {
  unit: "a candidate that one fact outside your reading decides is an `open` item",
  change: "a step that you cannot read lowers the confidence, as your instructions say",
};

function renderCompanions(picks, checks, target) {
  const why = picks.map((p) => `${p.file} (score ${p.score}: ${[...p.words, ...(p.paths ? [`${p.paths} path${p.paths === 1 ? "" : "s"}`] : [])].join(", ")})`).join("; ");
  const chosen = [
    ...(picks.length ? [`Chosen for this ${target} from the words and paths of its files: ${why}.`] : []),
    ...(checks.length ? [`The \`More to check\` blocks of ${MORE_FILE} are chosen by their words.`] : []),
  ].join(" ");
  const out = ["## Companion attack classes", "",
    `${chosen} Apply these sections too, to the code that they fit. They say what to look for; the rules and the output format above still decide what you report. Where a section says \`confirmed\` or \`needs_validation\`, use the output format above: ${OPEN_FACT[target]}.`, ""];
  for (const p of picks) {
    out.push(`### From ${p.file}`, "");
    for (const block of [p.core, ...p.sections.map((s) => s.text)]) out.push(block.replace(/^## (.*?)(?: \([^)]*\))?$/m, "#### $1"), "");
    if (p.more.length) out.push("#### More attack classes", "", ...p.more.flatMap((m) => [m.text, ""]));
    out.push(p.rules.replace(/^## (.*?)(?: \([^)]*\))?$/m, "#### $1"), "");
  }
  if (checks.length) out.push(`### From ${MORE_FILE}`, "", "#### More to check", "", ...checks.map((c) => c.text), "");
  return out.join("\n").trim();
}

/**
 * The companion attack classes for one unit or one change ([{ path, text }]): the companion files with the highest
 * scores above the threshold, and from each the core discipline, the attack-class sections whose words (their Signals:
 * line) the code uses most, the "More attack classes" blocks whose words the code uses, and the validation rules; and
 * the "More to check" bullets of MORE_FILE whose words the code uses. The More blocks get at most
 * COMPANION_LIMITS.moreBytes: the block with the lowest score leaves first. When the text is longer than
 * COMPANION_LIMITS.bytes, the section with the lowest score leaves first; a file without a section leaves with its More
 * blocks. Deterministic: the same files give the same text. `target` is "unit" or "change": the packet that holds the text.
 * `wanted`: names of catalogs that the planner asked for.
 * Returns { text, chosen }: text is "" when nothing is chosen.
 */
export function companionSection(files, dir = REFERENCES, target = "unit", wanted = []) {
  if (!OPEN_FACT[target]) throw new Error(`companionSection: unknown target ${target}`);
  // A catalog that the planner asks for comes first, also when the words of the code do not select it.
  const all = companionScores(files, dir);
  const scored = [
    ...all.filter((s) => wanted.includes(s.file)).map((s) => ({ ...s, score: Math.max(s.score, COMPANION_LIMITS.threshold) })),
    ...all.filter((s) => !wanted.includes(s.file) && s.score >= COMPANION_LIMITS.threshold),
  ].slice(0, COMPANION_LIMITS.files);
  const parts = companionParts(dir);
  const words = codeWords(files);
  const known = [...words.keys()];
  const uses = new Map();
  const count = (w) => {
    if (!uses.has(w)) uses.set(w, Math.min(known.reduce((n, k) => n + (k.startsWith(w) ? words.get(k) : 0), 0), COMPANION_LIMITS.perWord));
    return uses.get(w);
  };
  // The More blocks of a list that the code uses at least COMPANION_LIMITS.moreWords words of, highest score first.
  const usedBlocks = (blocks) => blocks.map((b, order) => ({ ...b, order, used: b.words.filter((w) => count(w) > 0).length, score: b.words.reduce((n, w) => n + count(w), 0) }))
    .filter((b) => b.used >= COMPANION_LIMITS.moreWords).sort((a, b) => b.score - a.score || a.order - b.order).slice(0, COMPANION_LIMITS.more);
  let picks = [];
  for (const s of scored) {
    const part = parts.get(s.file);
    const ranked = part.sections.map((sec, order) => ({ ...sec, order, score: sec.words.reduce((n, w) => n + count(w), 0) }))
      .filter((sec) => sec.score > 0 || wanted.includes(s.file)).sort((a, b) => b.score - a.score || a.order - b.order).slice(0, COMPANION_LIMITS.sections);
    if (!ranked.length) continue;
    // A section of a file with a higher score weighs more; the best section of each file has the score of its file.
    for (const sec of ranked) sec.weight = (s.score * Math.max(sec.score, 1)) / Math.max(ranked[0].score, 1);
    picks.push({ ...s, core: part.core, rules: part.rules, sections: ranked, more: usedBlocks(part.more) });
  }
  let checks = usedBlocks(moreChecks(dir));
  // The More blocks share COMPANION_LIMITS.moreBytes: the block with the lowest score leaves first, then the last.
  const pool = [...picks.flatMap((p) => p.more), ...checks].map((b, i) => ({ b, i })).sort((x, y) => y.b.score - x.b.score || x.i - y.i);
  while (pool.reduce((n, x) => n + Buffer.byteLength(x.b.text) + 1, 0) > COMPANION_LIMITS.moreBytes) pool.pop();
  const kept = new Set(pool.map((x) => x.b));
  for (const p of picks) p.more = p.more.filter((b) => kept.has(b));
  checks = checks.filter((b) => kept.has(b));
  const draw = () => (picks.length || checks.length ? renderCompanions(picks, checks, target) : "");
  let text = draw();
  while (picks.length && Buffer.byteLength(text) > COMPANION_LIMITS.bytes) {
    let low = null;
    for (const p of picks) for (const sec of p.sections) if (!low || sec.weight < low.sec.weight) low = { p, sec };
    low.p.sections = low.p.sections.filter((sec) => sec !== low.sec);
    picks = picks.filter((p) => p.sections.length);
    text = draw();
  }
  const chosen = picks.map((p) => ({ file: p.file, score: p.score, words: p.words, sections: p.sections.map((sec) => sec.name), more: p.more.map((b) => b.name) }));
  if (checks.length) chosen.push({ file: MORE_FILE, more: checks.map((b) => b.name) });
  return { text, chosen };
}

/** The section that a reviewer packet carries after its instructions. */
export function reviewerSection(dir = REFERENCES) {
  return ["## Attack classes", "",
    "These are the ordinary attack classes of this skill (ATTACK-CLASSES.md). Apply each class that fits the code to it, as the method says. They say what to look for; the rules and the output format above still decide what you report.", "",
    render(ORDINARY, dir)].join("\n");
}

// Framework defaults.

const FRAMEWORK_FILE = "FRAMEWORK-DEFAULTS.md";
// A packet gets the sections of at most `frameworks` frameworks, at most `supplements` sections marked
// `Kind: supplement` (they do not take the place of a framework), and at most `bytes` of framework text.
export const FRAMEWORK_LIMITS = Object.freeze({ frameworks: 2, supplements: 1, bytes: 3072 });

const frameworkCache = new Map();

/** A pattern of a `Files:` line as a regular expression for a path with `/`: the end of the path, at a `/`. */
function filePattern(glob) {
  return new RegExp(`(^|/)${glob.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^/]*")}$`);
}

const list = (line) => line.split(",").map((t) => t.trim()).filter(Boolean);

/**
 * The parts of FRAMEWORK-DEFAULTS.md: the text before the first section (without the title), and each section with
 * its name, its patterns, its imports, its defaults, and whether it is a supplement (`Kind: supplement`). Throws when a
 * section has no `Files:` line, no default, or a `Kind:` other than `supplement`.
 */
export function frameworkParts(dir = REFERENCES) {
  if (frameworkCache.has(dir)) return frameworkCache.get(dir);
  const text = readCatalog(dir, FRAMEWORK_FILE);
  const [head, ...rest] = text.split(/\n(?=## )/);
  const intro = head.replace(/^# .*\n/, "").trim();
  // A section keeps only its name, `Files:`, `Imports:`, `Kind:`, and `- ` lines; other lines (the source comments) stay in the file.
  const sections = rest.map((block) => {
    const lines = block.trim().split("\n");
    const name = lines[0].replace(/^## /, "").trim();
    const files = lines.find((l) => l.startsWith("Files:"));
    const imports = lines.find((l) => l.startsWith("Imports:"));
    const kind = lines.find((l) => l.startsWith("Kind:"));
    const defaults = lines.filter((l) => l.startsWith("- "));
    if (!files || !list(files.slice(6)).length) throw new Error(`${FRAMEWORK_FILE}: ${name} has no Files: line`);
    if (!defaults.length) throw new Error(`${FRAMEWORK_FILE}: ${name} has no default to check`);
    if (kind && kind.slice(5).trim() !== "supplement") throw new Error(`${FRAMEWORK_FILE}: ${name} has an unknown Kind: ${kind.slice(5).trim()}`);
    return { name, files: list(files.slice(6)).map(filePattern), imports: imports ? list(imports.slice(8)) : [], defaults, supplement: Boolean(kind) };
  });
  const parts = { intro, sections };
  frameworkCache.set(dir, parts);
  return parts;
}

/** The files of a unit ([{ path, text }]) that are a configuration of the framework of a section. */
function configFiles(section, files) {
  return files.filter((f) => section.files.some((p) => p.test(f.path)) && (!section.imports.length || section.imports.some((t) => f.text.includes(t))));
}

function renderFrameworks(intro, picks, target) {
  const out = ["## Framework security defaults", "", intro, ""];
  for (const p of picks) out.push(`### ${p.name}`, "", `Configuration in this ${target}: ${p.files.map((f) => `\`${f}\``).join(", ")}.`, "", ...p.defaults, "");
  return out.join("\n").trim();
}

/**
 * The framework section for the files of one unit ([{ path, text }]): the frameworks with the most configuration files
 * in the unit, then the first in FRAMEWORK-DEFAULTS.md, at most FRAMEWORK_LIMITS.frameworks; then, by the same order, at
 * most FRAMEWORK_LIMITS.supplements supplements, which come after the frameworks and do not take their places. When the
 * text is longer than FRAMEWORK_LIMITS.bytes, the supplements shrink and leave first; then the last framework leaves,
 * and the last defaults of a framework that is alone leave.
 * `target` is "unit" or "change": the packet that holds the text.
 * Returns { text, chosen }: text is "" when no file of the unit is a configuration of a framework.
 */
export function frameworkSection(files, dir = REFERENCES, target = "unit") {
  const { intro, sections } = frameworkParts(dir);
  const found = sections.map((s, order) => ({ name: s.name, order, supplement: s.supplement, defaults: s.defaults, files: configFiles(s, files).map((f) => f.path) }))
    .filter((p) => p.files.length).sort((a, b) => b.files.length - a.files.length || a.order - b.order);
  let picks = found.filter((p) => !p.supplement).slice(0, FRAMEWORK_LIMITS.frameworks);
  let extras = found.filter((p) => p.supplement).slice(0, FRAMEWORK_LIMITS.supplements);
  const shrink = (list) => (list[list.length - 1].defaults.length > 1 && list.length === 1
    ? [{ ...list[0], defaults: list[0].defaults.slice(0, -1) }] : list.slice(0, -1));
  const build = () => (picks.length || extras.length ? renderFrameworks(intro, [...picks, ...extras], target) : "");
  let text = build();
  while ((picks.length || extras.length) && Buffer.byteLength(text) > FRAMEWORK_LIMITS.bytes) {
    if (extras.length) extras = shrink(extras);
    else picks = shrink(picks);
    text = build();
  }
  const chosen = [...picks, ...extras].map((p) => ({ framework: p.name, files: p.files, defaults: p.defaults.length, ...(p.supplement ? { supplement: true } : {}) }));
  return { text, chosen };
}
