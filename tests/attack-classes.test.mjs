// Source: https://github.com/cloudflare/security-audit-skill
//   skills/security-audit/{attack-classes,framework-defaults}.test.cjs at commit ff8913ca900023b4b50b7d0db54fb9c321d7d29f
// Copyright (c) 2025-2026 Cloudflare, Inc. MIT License (full text in NOTICE).
// Changes: one ES module; the tests of what was not ported are left out; temporary
// folders are removed; a test for the catalogs that the planner asks for.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  COMPANION_FILES, COMPANION_LIMITS, FRAMEWORK_LIMITS, MORE_FILE, ORDINARY, REFERENCES, companionParts, companionSection, frameworkParts,
  frameworkSection, moreChecks, render, reviewerSection,
} from '../lib/attack-classes.mjs';
import { tempDir } from './helpers.mjs';

test("every catalog names its origin, every named block is in the class files, and no line is longer than a read tool shows", () => {
  for (const file of fs.readdirSync(REFERENCES)) {
    assert.match(fs.readFileSync(path.join(REFERENCES, file), "utf8"), /^<!-- Source: https:\/\/github\.com\/cloudflare\/security-audit-skill, [^\n]*MIT License/, file);
  }
  const text = render(ORDINARY);
  for (const [, names] of ORDINARY) for (const name of names) assert.ok(text.includes(name), name);
  assert.ok(text.split("\n").every((l) => l.length <= 2000));
});

test("the reviewer section holds each ordinary class once, without the six-phase agent note", () => {
  const text = reviewerSection();
  for (const name of ORDINARY[0][1]) assert.equal(text.split(`**${name}**`).length - 1, 1, name);
  assert.doesNotMatch(text, /subagent_type/);
  assert.match(text, /Failure paths/);
});

test("a catalog that the planner asks for is added even when the code does not select it", () => {
  const files = [{ path: "src/math.py", text: "def add(a, b):\n    return a + b\n" }];
  assert.deepEqual(companionSection(files).chosen, []);
  const { text, chosen } = companionSection(files, undefined, "unit", ["AI-AND-LLM.md"]);
  assert.equal(chosen[0].file, "AI-AND-LLM.md");
  assert.ok(chosen[0].sections.length >= 1);
  assert.ok(Buffer.byteLength(text) <= COMPANION_LIMITS.bytes);
});

const OAUTH = [
  "export async function oauthCallback(request, env) {",
  "  const { code, state } = parseQuery(request.url);",
  "  const session = await loadSession(request.headers.get('cookie'));",
  "  if (state !== session.oauthState) throw new Error('csrf');",
  "  const token = await exchange(code, env.OIDC_CLIENT_SECRET, session.redirect_uri);",
  "  const claims = verifyJwt(token.id_token, jwks, { issuer, audience });",
  "  return login(session, claims.sub);",
  "}",
].join("\n");

test("each companion file has its signal lines, and each attack-class section a Signals: line with words; a missing or empty line is an error", (t) => {
  const parts = companionParts();
  for (const file of COMPANION_FILES) {
    const part = parts.get(file);
    assert.ok(part.sections.length >= 3, file);
    for (const sec of part.sections) {
      assert.ok(sec.words.length && sec.words.every((w) => /^[a-z0-9_]+$/.test(w)), `${file}: ${sec.name}`);
      assert.doesNotMatch(sec.text, /^(Signals|Path signals):/m, "a packet gets the section without its signal line");
    }
  }
  const copy = (edit) => {
    const dir = tempDir(t);
    for (const file of COMPANION_FILES) fs.writeFileSync(path.join(dir, file), fs.readFileSync(path.join(REFERENCES, file), "utf8"));
    const file = path.join(dir, "CLIENT-SIDE.md");
    fs.writeFileSync(file, edit(fs.readFileSync(file, "utf8")));
    return dir;
  };
  assert.ok(companionParts(copy((t) => t)).get("CLIENT-SIDE.md"), "an unchanged copy reads");
  const section = /^(## DOM and object-state attack classes[^\n]*\n)Signals: [^\n]*\n/m;
  assert.throws(() => companionParts(copy((t) => t.replace(section, "$1"))), /CLIENT-SIDE\.md: the section DOM and object-state attack classes has no Signals: line/);
  assert.throws(() => companionParts(copy((t) => t.replace(section, "$1Signals: \n"))), /has no Signals: line with words/);
  assert.throws(() => companionParts(copy((t) => t.replace(/^Signals: [^\n]*\n/m, ""))), /CLIENT-SIDE\.md: no Signals: line with terms under the title/);
  assert.throws(() => companionParts(copy((t) => t.replace(/^Path signals: [^\n]*$/m, "Path signals:"))), /no Path signals: line/);
});

test("a unit with OAuth code gets sections of WEB-PROTOCOL-AND-AUTH.md; a plain arithmetic unit gets none", () => {
  const auth = companionSection([{ path: "src/auth/oauth_callback.ts", text: OAUTH }]);
  assert.equal(auth.chosen[0].file, "WEB-PROTOCOL-AND-AUTH.md");
  assert.ok(auth.chosen[0].sections.includes("Federated-identity attack classes"));
  assert.match(auth.text, /^## Companion attack classes\n\nChosen for this unit from the words and paths of its files: WEB-PROTOCOL-AND-AUTH\.md \(score \d+: /);
  assert.match(auth.text, /^#### Core discipline$/m);
  assert.match(auth.text, /^#### Federated-identity attack classes$/m);
  assert.match(auth.text, /^#### Validation rules$/m);
  assert.match(auth.text, /\*\*OAuth\/OIDC request and callback binding\*\*/);
  assert.doesNotMatch(auth.text, /subagent_type|^\s*Signals:/m);
  assert.deepEqual(companionSection([{ path: "src/auth/oauth_callback.ts", text: OAUTH }]), auth, "the same files give the same sections");
  const plain = companionSection([{ path: "src/math.py", text: "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n" }]);
  assert.deepEqual(plain, { text: "", chosen: [] });
});

test("a More block reaches a packet when the code uses two of its words: blocks of a chosen companion file, and More to check bullets of ATTACK-CLASSES.md", () => {
  const code = `${OAUTH}\nconst dpop = req.headers.get('dpop'); const jkt = thumbprint(dpop.jwk); if (claims.cnf.jkt !== jkt) throw new Error('proof');\nconst coupon = await redeemVoucher(user, req.body.coupon); applyPromo(order, coupon);\n`;
  const r = companionSection([{ path: "src/auth/oauth_callback.ts", text: code }]);
  const web = r.chosen.find((c) => c.file === "WEB-PROTOCOL-AND-AUTH.md");
  assert.ok(web.more.includes("Sender-constrained token and proof binding") && web.more.length <= COMPANION_LIMITS.more, web.more.join(", "));
  assert.match(r.text, /^#### More attack classes\n\n\*\*/m);
  assert.match(r.text, /^\*\*Sender-constrained token and proof binding\*\*\nVerifiers of sender-constrained tokens/m);
  const checks = r.chosen.find((c) => c.file === MORE_FILE);
  assert.deepEqual(checks.more, ["Atomic benefit redemption"]);
  assert.match(r.text, /^### From ATTACK-CLASSES\.md\n\n#### More to check\n\n- \*\*Atomic benefit redemption\*\*/m);
  assert.doesNotMatch(r.text, /^\s*Signals:/m, "a packet gets a block without its signal line");
  // One word is not enough: `redirect` alone selects no bullet.
  assert.ok(!companionSection([{ path: "a.js", text: "redirect(next);\n" }]).chosen.length);
  // A unit with only bullet words gets the bullets, without a companion file.
  const only = companionSection([{ path: "src/shop.js", text: "const coupon = redeem(req.body.coupon);\n" }]);
  assert.deepEqual(only.chosen, [{ file: MORE_FILE, more: ["Atomic benefit redemption"] }]);
  assert.match(only.text, /^## Companion attack classes\n\nThe `More to check` blocks of ATTACK-CLASSES\.md are chosen by their words\. Apply/);
  assert.ok(moreChecks().length >= 50);
});

test("the More blocks of a packet stay within their part of the byte cap, and a diff packet gets its own sentence for facts that it cannot read", () => {
  // The words of every bullet: far more than the More part of the cap.
  const text = moreChecks().map((b) => b.words.join(" ")).join("\n");
  const r = companionSection([{ path: "src/all.js", text }]);
  const more = r.chosen.flatMap((c) => c.more || []);
  assert.ok(more.length >= 1);
  const bytes = more.reduce((n, name) => n + Buffer.byteLength(moreChecks().concat(...[...companionParts().values()].map((p) => p.more)).find((b) => b.name === name).text) + 1, 0);
  assert.ok(bytes <= COMPANION_LIMITS.moreBytes, `${bytes} bytes`);
  assert.ok(Buffer.byteLength(r.text) <= COMPANION_LIMITS.bytes);
  assert.ok(r.chosen.find((c) => c.file === MORE_FILE).more.length <= COMPANION_LIMITS.more);
  const change = companionSection([{ path: "src/auth/oauth_callback.ts", text: OAUTH }], undefined, "change");
  assert.match(change.text, /Chosen for this change from the words/);
  assert.match(change.text, /a step that you cannot read lowers the confidence/);
  assert.doesNotMatch(change.text, /`open` item/);
  assert.throws(() => companionSection([], undefined, "other"), /unknown target/);
});

test("each More block has its Signals: line; a missing line is an error that names the block", (t) => {
  for (const part of companionParts().values()) for (const b of part.more) assert.ok(b.words.every((w) => /^[a-z0-9_]+$/.test(w)), b.name);
  for (const b of moreChecks()) assert.ok(b.words.length && b.words.every((w) => /^[a-z0-9_]+$/.test(w)), b.name);
  // A block needs two of its words: a word that starts another word of the block would count one code word twice.
  for (const b of [...moreChecks(), ...[...companionParts().values()].flatMap((p) => p.more)]) {
    for (const w of b.words) assert.ok(!b.words.some((v) => v !== w && v.startsWith(w)), `${b.name}: ${w}`);
  }
  const dir = tempDir(t);
  for (const file of [...COMPANION_FILES, MORE_FILE]) fs.writeFileSync(path.join(dir, file), fs.readFileSync(path.join(REFERENCES, file), "utf8"));
  const edit = (file, from, to) => fs.writeFileSync(path.join(dir, file), fs.readFileSync(path.join(REFERENCES, file), "utf8").replace(from, to));
  edit("CLIENT-SIDE.md", /(\*\*Cookie[^\n]*\*\*\n|\*\*Sanitizer output re-interpretation\*\*\n)Signals: [^\n]*\n/, "$1");
  assert.throws(() => companionParts(dir), /CLIENT-SIDE\.md: the block Sanitizer output re-interpretation has no Signals: line/);
  edit(MORE_FILE, /(- \*\*Atomic benefit redemption\*\*[^\n]*\n)  Signals: [^\n]*\n/, "$1");
  assert.throws(() => moreChecks(dir), /ATTACK-CLASSES\.md: the block Atomic benefit redemption has no Signals: line/);
});

test("the companion text of a packet stays within the byte cap: the section with the lowest score leaves first", () => {
  // Strong signals for several files: their sections together are far above the cap.
  const text = `${OAUTH}\n${"const reply = await openai.chat.completions.create({ prompt, tool_call, embedding, mcp, agent, system_prompt, markdown });\n".repeat(20)}`;
  const files = [{ path: "src/auth/llm_login.ts", text }, { path: "src/llm/prompt_tools.ts", text }];
  const r = companionSection(files);
  assert.ok(Buffer.byteLength(r.text) <= COMPANION_LIMITS.bytes, `${Buffer.byteLength(r.text)} bytes`);
  assert.ok(r.chosen.length >= 1 && r.chosen.length <= COMPANION_LIMITS.files);
  for (const c of r.chosen) assert.ok(c.sections.length >= 1 && c.sections.length <= COMPANION_LIMITS.sections, c.file);
  const all = r.chosen.reduce((n, c) => n + c.sections.length, 0);
  assert.ok(all < COMPANION_LIMITS.files * COMPANION_LIMITS.sections, "the cap removed at least one section");
});

const SUPERSET = "WTF_CSRF_ENABLED = True\nWTF_CSRF_EXEMPT_LIST = ['superset.views.core.log']\nSECRET_KEY = 'x'\n";

test("each section of FRAMEWORK-DEFAULTS.md has a Files: line and defaults to check", () => {
  const { intro, sections } = frameworkParts();
  assert.match(intro, /Candidate rules/);
  assert.ok(sections.length >= 9);
  for (const s of sections) assert.ok(s.files.length && s.defaults.length, s.name);
});

test("a unit with superset_config.py gets the Superset section; a plain unit gets none", () => {
  const r = frameworkSection([{ path: "docker/pythonpath/superset_config.py", text: SUPERSET }, { path: "src/app.py", text: "x = 1\n" }]);
  assert.deepEqual(r.chosen.map((c) => [c.framework, c.files]), [["Superset", ["docker/pythonpath/superset_config.py"]]]);
  assert.match(r.text, /^## Framework security defaults\n/);
  assert.match(r.text, /^### Superset\n\nConfiguration in this unit: `docker\/pythonpath\/superset_config\.py`\.$/m);
  assert.match(r.text, /WTF_CSRF_EXEMPT_LIST/);
  assert.doesNotMatch(r.text, /^(Files|Imports):/m, "the detection lines stay in the markdown file");
  assert.deepEqual(frameworkSection([{ path: "src/math.py", text: "def add(a, b):\n    return a + b\n" }]), { text: "", chosen: [] });
});

test("a file name needs its import when the section names one: settings.py of Django, a Flask app, an Express app", () => {
  const pick = (files) => frameworkSection(files).chosen.map((c) => c.framework);
  assert.deepEqual(pick([{ path: "app/settings.py", text: "TIMEOUT = 3\n" }]), []);
  assert.deepEqual(pick([{ path: "app/settings.py", text: "INSTALLED_APPS = ['django.contrib.admin']\n" }]), ["Django"]);
  assert.deepEqual(pick([{ path: "web/__init__.py", text: "from flask import Flask\napp = Flask(__name__)\n" }]), ["Flask"]);
  assert.deepEqual(pick([{ path: "src/server.ts", text: "import express from 'express';\nconst app = express();\n" }]), ["Express"]);
  assert.deepEqual(pick([{ path: "src/routes.ts", text: "const r = express.Router();\n" }]), [], "a router file is not the app setup");
  assert.deepEqual(pick([{ path: "config/environments/production.rb", text: "Rails.application.configure do\nend\n" }]), ["Rails"]);
  assert.deepEqual(pick([{ path: "src/main/resources/application-prod.yml", text: "server:\n  port: 8080\n" }]), ["Spring Boot"]);
  assert.deepEqual(pick([{ path: "deploy/Caddyfile", text: "example.com {\n}\n" }]), ["Caddy"]);
});

test("the framework text stays within the byte cap and the framework limit", (t) => {
  const files = [
    { path: "superset_config.py", text: SUPERSET }, { path: "settings.py", text: "INSTALLED_APPS = []\n" },
    { path: "nginx.conf", text: "server { listen 80; server_name a; location / { proxy_pass http://b; } }\n" },
    { path: "Caddyfile", text: "a {\n}\n" }, { path: "envoy.yaml", text: "static_resources:\n  listeners: []\n" },
  ];
  const r = frameworkSection(files);
  assert.ok(Buffer.byteLength(r.text) <= FRAMEWORK_LIMITS.bytes, `${Buffer.byteLength(r.text)} bytes`);
  assert.ok(r.chosen.length >= 1 && r.chosen.length <= FRAMEWORK_LIMITS.frameworks);
  assert.deepEqual(frameworkSection(files), r, "the same files give the same text");
  // A cap below one section keeps the first defaults of the first framework only.
  const dir = tempDir(t);
  const long = `# T\n\nIntro.\n\n## Big\nFiles: big.conf\n\n${Array.from({ length: 60 }, (_, i) => `- Default ${i}: ${"x".repeat(80)}`).join("\n")}\n`;
  fs.writeFileSync(path.join(dir, "FRAMEWORK-DEFAULTS.md"), long);
  const big = frameworkSection([{ path: "big.conf", text: "" }], dir);
  assert.ok(Buffer.byteLength(big.text) <= FRAMEWORK_LIMITS.bytes);
  assert.ok(big.chosen[0].defaults > 1 && big.chosen[0].defaults < 60);
});

test("a supplement comes after the frameworks and does not take their places: Vite code next to Express and nginx", () => {
  const vite = { path: "src/components/Feed.tsx", text: "export function Feed() { if (import.meta.env.DEV) console.log('feed'); return null; }\n" };
  const express = { path: "src/server.ts", text: "import express from 'express';\nconst app = express();\n" };
  const nginx = { path: "nginx.conf", text: "server { listen 80; server_name a; location / { proxy_pass http://b; } }\n" };
  const many = Array.from({ length: 4 }, (_, i) => ({ ...vite, path: `src/components/Feed${i}.tsx` }));
  const both = frameworkSection([express, ...many]);
  assert.deepEqual(both.chosen.map((c) => [c.framework, Boolean(c.supplement)]), [["Express", false], ["Vite-transformed code", true]], "four Vite files do not outrank one Express file");
  assert.ok(both.text.indexOf("### Express") < both.text.indexOf("### Vite-transformed code"), "the supplement comes last");
  const full = frameworkSection([express, nginx, ...many]);
  assert.deepEqual(full.chosen.filter((c) => !c.supplement).map((c) => c.framework), ["Express", "nginx"], "the supplement takes no place of a framework");
  for (const r of [both, full]) assert.ok(Buffer.byteLength(r.text) <= FRAMEWORK_LIMITS.bytes, `${Buffer.byteLength(r.text)} bytes`);
  assert.deepEqual(frameworkSection([vite]).chosen.map((c) => c.framework), ["Vite-transformed code"], "alone, the supplement is the section");
  assert.deepEqual(frameworkSection([{ path: "src/a.ts", text: "const mode = process.env.MODE;\n" }]).chosen, [], "no Vite flag, no section");
});

test("the byte cap shortens and drops a supplement before any framework", (t) => {
  const dir = tempDir(t);
  const lines = (n, w) => Array.from({ length: n }, (_, i) => `- ${w} ${i}: ${"x".repeat(90)}`).join("\n");
  fs.writeFileSync(path.join(dir, "FRAMEWORK-DEFAULTS.md"), `# T\n\nIntro.\n\n## A\nFiles: a.conf\n\n${lines(12, "A")}\n\n## B\nFiles: b.conf\n\n${lines(12, "B")}\n\n## S\nFiles: *.ts\nImports: FLAG\nKind: supplement\n\n${lines(12, "S")}\n`);
  const r = frameworkSection([{ path: "a.conf", text: "" }, { path: "b.conf", text: "" }, { path: "x.ts", text: "FLAG" }], dir);
  assert.ok(Buffer.byteLength(r.text) <= FRAMEWORK_LIMITS.bytes);
  assert.deepEqual(r.chosen.filter((c) => !c.supplement).map((c) => [c.framework, c.defaults]), [["A", 12], ["B", 12]], "the frameworks keep every default");
  assert.ok(!r.chosen.some((c) => c.supplement && c.defaults === 12), "the supplement shrank or left");
  const odd = tempDir(t);
  fs.writeFileSync(path.join(odd, "FRAMEWORK-DEFAULTS.md"), "# T\n\nIntro.\n\n## A\nFiles: a.conf\nKind: other\n\n- d\n");
  assert.throws(() => frameworkParts(odd), /A has an unknown Kind: other/);
});

test("a section without a Files: line or without a default is an error", (t) => {
  for (const [body, error] of [["## A\n\n- d\n", /A has no Files: line/], ["## A\nFiles: a.conf\n", /A has no default/]]) {
    const dir = tempDir(t);
    fs.writeFileSync(path.join(dir, "FRAMEWORK-DEFAULTS.md"), `# T\n\nIntro.\n\n${body}`);
    assert.throws(() => frameworkParts(dir), error);
  }
});

const WORKER = "import { WorkerEntrypoint } from 'cloudflare:workers';\nexport default { async fetch(request, env, ctx) { ctx.waitUntil(log(request)); return new Response('ok'); } };\n";
const WRANGLER = '{\n  "name": "api",\n  "main": "src/index.ts",\n  "compatibility_date": "2026-01-01",\n  "routes": [{ "pattern": "api.example.com", "custom_domain": true }]\n}\n';
const CLOUDFLARED = "tunnel: 6ff42ae2\ncredentials-file: /etc/cloudflared/6ff42ae2.json\ningress:\n  - hostname: app.example.com\n    service: http://localhost:8000\n  - service: http_status:404\n";

test("Cloudflare platform projects get their sections; a plain Node project gets none", () => {
  const pick = (files) => frameworkSection(files).chosen.map((c) => c.framework);
  assert.deepEqual(pick([{ path: "src/index.ts", text: WORKER }, { path: "wrangler.jsonc", text: WRANGLER }]), ["Cloudflare Workers (wrangler)", "Cloudflare Workers runtime"]);
  assert.deepEqual(pick([{ path: "wrangler.toml", text: 'name = "api"\nworkers_dev = true\n' }]), ["Cloudflare Workers (wrangler)"]);
  assert.deepEqual(pick([
    { path: "public/_headers", text: "/*\n  X-Frame-Options: DENY\n" }, { path: "public/_routes.json", text: '{"version":1,"include":["/*"],"exclude":["/static/*"]}\n' },
    { path: "functions/api/[id].ts", text: "export const onRequest: PagesFunction = async (context) => new Response('x');\n" },
  ]), ["Cloudflare Pages and static assets", "Cloudflare Workers runtime"]);
  assert.deepEqual(pick([{ path: "deploy/cloudflared/config.yml", text: CLOUDFLARED }]), ["cloudflared"]);
  assert.deepEqual(pick([{ path: "config.yml", text: "port: 8080\nlog: debug\n" }]), [], "a config.yml without a tunnel is not cloudflared");
  assert.deepEqual(pick([{ path: "infra/access.tf", text: 'resource "cloudflare_zero_trust_access_policy" "p" {\n  decision = "bypass"\n}\n' }]), ["Terraform (cloudflare provider)"]);
  assert.deepEqual(pick([{ path: "infra/aws.tf", text: 'resource "aws_s3_bucket" "b" {}\n' }]), []);
  assert.deepEqual(pick([{ path: "src/room.ts", text: "export class Room extends DurableObject {}\nconst stub = env.ROOM.getByName(name);\n" }]), ["Durable Objects"]);
  assert.deepEqual(pick([{ path: "src/room.ts", text: "import { DurableObject } from 'cloudflare:workers';\nexport class Room extends DurableObject {}\n" }]),
    ["Durable Objects", "Cloudflare Workers runtime"], "with the same number of files, a specific section comes before the runtime section");
  assert.deepEqual(pick([{ path: "src/chat.ts", text: "import { AIChatAgent } from 'agents/ai-chat-agent';\n" }]), ["Workers AI and AI Gateway"]);
  assert.deepEqual(pick([{ path: "src/mail.ts", text: "export default { async email(message: ForwardableEmailMessage) {} };\n" }]), ["Cloudflare Workers services"]);
  assert.deepEqual(pick([{ path: ".github/workflows/deploy.yml", text: "steps:\n  - uses: cloudflare/wrangler-action@v3\n" }]), ["Cloudflare API in CI"]);
  assert.deepEqual(pick([
    { path: "package.json", text: '{"dependencies":{"hono":"4"}}\n' }, { path: "src/server.ts", text: "import { Hono } from 'hono';\nimport { serve } from '@hono/node-server';\n" },
    { path: "src/db.ts", text: "export const query = (sql) => pool.query(sql);\n" }, { path: "config.yaml", text: "port: 3000\n" },
  ]), [], "a plain Node project");
});

test("the platform sections stay within the byte cap: two short sections fit, more leave", () => {
  const files = [
    { path: "src/index.ts", text: `${WORKER}export class Room extends DurableObject {}\nenv.AI.run('@cf/meta/llama');\n` }, { path: "wrangler.jsonc", text: WRANGLER },
    { path: "public/_headers", text: "/*\n  X-Frame-Options: DENY\n" }, { path: "cloudflared/config.yml", text: CLOUDFLARED }, { path: "main.tf", text: 'provider "cloudflare" {}\nresource "cloudflare_record" "a" {}\n' },
  ];
  const r = frameworkSection(files);
  assert.ok(Buffer.byteLength(r.text) <= FRAMEWORK_LIMITS.bytes, `${Buffer.byteLength(r.text)} bytes`);
  assert.equal(r.chosen.length, FRAMEWORK_LIMITS.frameworks);
  for (const c of r.chosen) assert.ok(c.defaults >= 5, `${c.framework} keeps its defaults`);
  assert.doesNotMatch(r.text, /<!--|developers\.cloudflare\.com/, "the source comments stay in the markdown file");
});

test("a platform without a section of its own gets the generic questions", () => {
  const r = frameworkSection([{ path: "web/vercel.json", text: "{}" }]);
  assert.deepEqual(r.chosen.map((c) => c.framework), ["Other serverless and static-hosting platforms"]);
  assert.match(r.text, /^- Static paths: /m);
});
