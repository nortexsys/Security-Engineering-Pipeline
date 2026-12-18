#!/usr/bin/env node
// Looks at a project and creates its dossier.
//
// Usage: node lib/setup.mjs inspect [--cwd <dir>]
//        node lib/setup.mjs create --visibility public|private
//             [--threat-model repo|private] [--no-repo-files] [--cwd <dir>]

import { accessSync, constants, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { REPO_DIR, createDossier, isSetUp, locate, readShared } from './dossier/dossier.mjs';
import { isMain } from './paths.mjs';
import safeGit from './safe/safe-git.cjs';
import targetFiles from './safe/target-files.cjs';

const TOOLS = ['gitleaks', 'trivy', 'semgrep'];

const BY_FILE = [
  ['JavaScript/TypeScript (Node.js)', /(^|\/)package\.json$/],
  ['Python', /(^|\/)(pyproject\.toml|requirements[^/]*\.txt|setup\.py|Pipfile)$/],
  ['Go', /(^|\/)go\.mod$/],
  ['Rust', /(^|\/)Cargo\.toml$/],
  ['Java/Kotlin', /(^|\/)(pom\.xml|build\.gradle(\.kts)?)$/],
  ['.NET', /\.(csproj|fsproj|sln)$/],
  ['Ruby', /(^|\/)Gemfile$/],
  ['PHP', /(^|\/)composer\.json$/],
  ['C/C++', /\.(c|cc|cpp|cxx)$/],
  ['Docker', /(^|\/)(Dockerfile[^/]*|(docker-)?compose\.ya?ml)$/],
  ['Terraform', /\.tf$/],
  ['GitHub Actions', /^\.github\/workflows\/[^/]+\.ya?ml$/],
  ['GitLab CI', /^\.gitlab-ci\.yml$/],
  ['Supabase', /(^|\/)supabase\/(migrations\/|functions\/|config\.toml$)/],
];
const BY_PACKAGE = {
  react: 'React', vue: 'Vue', svelte: 'Svelte', '@angular/core': 'Angular', next: 'Next.js', nuxt: 'Nuxt', vite: 'Vite',
  express: 'Express', fastify: 'Fastify', '@nestjs/core': 'NestJS', electron: 'Electron', 'react-native': 'React Native',
  '@supabase/supabase-js': 'Supabase', '@anthropic-ai/sdk': 'LLM API', openai: 'LLM API', ai: 'LLM API', langchain: 'LLM API',
};

function listFiles(root) {
  try {
    const out = safeGit.gitTarget(root, ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { maxBuffer: 256 * 1024 * 1024 });
    return out.toString('utf8').split('\0').filter(Boolean);
  } catch (error) {
    safeGit.rethrowRefused(error);
    return readdirSync(root, { withFileTypes: true }).filter((entry) => entry.isFile()).map((entry) => entry.name);
  }
}

export function detectStack(root) {
  const files = listFiles(root);
  const stack = new Set(BY_FILE.filter(([, pattern]) => files.some((file) => pattern.test(file))).map(([name]) => name));
  for (const file of files.filter((name) => /(^|\/)package\.json$/.test(name)).slice(0, 50)) {
    const { text } = targetFiles.readTarget(root, file, { maxBytes: 1024 * 1024 });
    try {
      const { dependencies, devDependencies } = JSON.parse(text);
      for (const name of Object.keys({ ...dependencies, ...devDependencies })) {
        if (Object.hasOwn(BY_PACKAGE, name)) stack.add(BY_PACKAGE[name]);
      }
    } catch {
      // unreadable manifest: its dependencies are not listed
    }
  }
  return [...stack].sort();
}

// Looks a program up in PATH without running it. Relative entries are skipped, so
// that a file of the reviewed project is never taken for the tool.
export function findProgram(name, env = process.env) {
  const windows = process.platform === 'win32';
  const extensions = windows ? (env.PATHEXT || '.EXE;.CMD;.BAT').split(';') : [''];
  for (const dir of (env.PATH ?? env.Path ?? '').split(path.delimiter)) {
    if (!path.isAbsolute(dir)) continue;
    for (const extension of extensions) {
      const file = path.join(dir, name + extension.toLowerCase());
      try {
        accessSync(file, windows ? constants.F_OK : constants.X_OK);
        if (statSync(file).isFile()) return file;
      } catch {
        // not here
      }
    }
  }
  return null;
}

export function inspect(dir, home) {
  const dossier = locate(dir, home);
  return {
    project: dossier.id,
    root: dossier.root,
    private_dossier: dossier.privateDir,
    already_set_up: isSetUp(dossier),
    config: readShared(dossier, 'config.json'),
    stack: detectStack(dossier.root),
    tools: Object.fromEntries(TOOLS.map((name) => [name, findProgram(name)])),
  };
}

if (isMain(import.meta.url)) {
  try {
    const { values, positionals } = parseArgs({
      allowPositionals: true,
      options: {
        cwd: { type: 'string' }, visibility: { type: 'string' }, 'threat-model': { type: 'string' }, 'no-repo-files': { type: 'boolean' },
      },
    });
    const dir = values.cwd ?? process.cwd();
    if (positionals[0] === 'inspect') {
      console.log(JSON.stringify(inspect(dir), null, 2));
    } else if (positionals[0] === 'create') {
      const dossier = locate(dir);
      const { config, threat_model: threatModel } = createDossier(dossier, {
        visibility: values.visibility, threatModel: values['threat-model'], repoFiles: !values['no-repo-files'],
      });
      console.log(JSON.stringify({
        project: dossier.id,
        repo_files: values['no-repo-files'] ? null : path.join(dossier.root, REPO_DIR),
        private_dossier: dossier.privateDir,
        config,
        threat_model: threatModel,
      }, null, 2));
    } else {
      throw new Error('usage: setup.mjs inspect | create --visibility public|private');
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
