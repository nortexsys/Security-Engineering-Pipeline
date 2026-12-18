// Reads the threat model file (format: skills/threat-model/FORMAT.md): its surfaces and
// the path patterns that tie each one to code.
//
// Source: https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/diff-review/build-packet.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: only compileGlob, parseThreatModel and focusThreatModel, as an ES module.

/**
 * Compiles a path glob into a matcher with a `test(path)` method. `*` and `?` stay in one path segment,
 * `**` crosses segments, and `**` + `/` also matches no segment. A glob that names a directory covers
 * everything under it. The match takes time in proportion to glob length times path length: a glob
 * from a threat model cannot make the match slow.
 */
export function compileGlob(glob) {
  const g = glob.replace(/^\.\//, "").replace(/^\//, "").replace(/\/+$/, "");
  const tokens = [];
  for (let i = 0; i < g.length; i += 1) {
    if (g[i] !== "*" || g[i + 1] !== "*") { tokens.push(g[i]); continue; }
    while (g[i + 1] === "*") i += 1;
    if (g[i + 1] === "/") { i += 1; tokens.push("**/"); } else tokens.push("**");
  }
  return {
    glob,
    test(name) {
      // at[p]: the tokens read so far can match the first p characters of the name.
      let at = new Uint8Array(name.length + 1);
      at[0] = 1;
      for (const token of tokens) {
        const next = new Uint8Array(name.length + 1);
        let seen = 0;
        let any = 0;
        for (let p = 0; p <= name.length; p += 1) {
          const before = p > 0 ? name[p - 1] : "";
          if (token === "**") next[p] = at[p] || (p > 0 && next[p - 1]) ? 1 : 0;
          else if (token === "**/") next[p] = at[p] || (seen && before === "/") ? 1 : 0;
          else if (token === "*") next[p] = at[p] || (p > 0 && next[p - 1] && before !== "/") ? 1 : 0;
          else if (token === "?") next[p] = p > 0 && at[p - 1] && before !== "/" ? 1 : 0;
          else next[p] = p > 0 && at[p - 1] && before === token ? 1 : 0;
          seen = seen || at[p];
          any = any || next[p];
        }
        if (!any) return false;
        at = next;
      }
      if (at[name.length]) return true;
      for (let p = 0; p < name.length; p += 1) if (at[p] && name[p] === "/") return true;
      return false;
    },
  };
}

/** Reads surfaces (`### S1 name` with a `paths:` entry) from a threat model in the skill's format. */
export function parseThreatModel(text) {
  const surfaces = [];
  let current = null;
  let list = null; // the text of a `paths:` entry that can continue on the next line
  const lines = text.split("\n");
  const closeSurface = (end) => { if (current && current.end === null) current.end = end; };
  const closeList = () => {
    if (list === null) return;
    const quoted = list.match(/`[^`]+`/g);
    const items = quoted ? quoted.map((q) => q.slice(1, -1)) : list.split(",");
    for (const item of items) {
      const glob = item.trim();
      if (glob && glob.length < 300) current.globs.push(glob);
    }
    list = null;
  };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    if (heading) {
      closeList();
      const level = heading[1].length;
      const surface = level >= 2 && level <= 4 ? /^(S\d+)\b[\s:.—-]*(.*)$/.exec(heading[2]) : null;
      if (surface) {
        closeSurface(i);
        // `start` and `end` are the lines of the surface, and `pathLines` the lines of its `paths:` entries.
        current = { id: surface[1], name: surface[2].trim(), level, globs: [], start: i, end: null, pathLines: [] };
        surfaces.push(current);
      } else if (current && level <= current.level) {
        // A heading at the level of the surface or above it ends the surface. A deeper heading is a part of it.
        closeSurface(i);
        current = null;
      }
      continue;
    }
    // A long entry is wrapped: an indented line, or a line after a comma, that is not a new list item continues it.
    if (list !== null && line.trim() && !/^\s*([-*+]|\d+[.)])\s/.test(line) && (/^\s/.test(line) || /,\s*$/.test(list))) {
      list += ` ${line.trim()}`;
      current.pathLines.push(i);
      continue;
    }
    closeList();
    const paths = current && /^\s*[-*]?\s*\**paths\**\s*:\s*(.*)$/i.exec(line);
    if (paths) { list = paths[1]; current.pathLines.push(i); }
  }
  closeList();
  closeSurface(lines.length);
  for (const s of surfaces) s.patterns = s.globs.map(compileGlob);
  return surfaces;
}

/**
 * A threat model with the surfaces that the change does not touch reduced to their heading and paths.
 * The sections that apply to every change (principals, wanted, not wanted, validation, global invariants) stay whole.
 */
export function focusThreatModel(text, surfaces, touched) {
  const lines = text.split("\n");
  const out = [];
  let reduced = 0;
  let at = 0;
  for (const s of surfaces) {
    if (touched.has(s.id) || s.end - s.start <= s.pathLines.length + 2) continue;
    out.push(...lines.slice(at, s.start + 1), ...s.pathLines.map((i) => lines[i]), "[not shown: no file of this unit is in this surface]", "");
    at = s.end;
    reduced += 1;
  }
  out.push(...lines.slice(at));
  return { text: out.join("\n"), reduced };
}
