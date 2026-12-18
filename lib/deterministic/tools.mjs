// The scanners: how to find them, install them and run them.
//
// A scan never uses the network. What the scanners need (Trivy's vulnerability
// database, Semgrep's rules) is downloaded beforehand by scan.mjs update, with the
// user's permission.

import { accessSync, constants, existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { PLUGIN_ROOT } from '../paths.mjs';

const UV = {
  win32: 'winget install --id astral-sh.uv -e',
  darwin: 'brew install uv',
};
const UV_DOCS = 'https://docs.astral.sh/uv/getting-started/installation/';

const INSTALL = {
  gitleaks: {
    win32: ['winget install --id Gitleaks.Gitleaks -e'],
    darwin: ['brew install gitleaks'],
    other: ['brew install gitleaks'],
    page: 'https://github.com/gitleaks/gitleaks/releases',
  },
  trivy: {
    win32: ['winget install --id AquaSecurity.Trivy -e'],
    darwin: ['brew install trivy'],
    other: ['brew install trivy'],
    page: 'https://trivy.dev/latest/getting-started/installation/',
  },
  semgrep: {
    win32: [UV.win32, 'uv tool install semgrep'],
    darwin: [UV.darwin, 'uv tool install semgrep'],
    other: ['uv tool install semgrep'],
    page: `https://github.com/semgrep/semgrep#readme (uv: ${UV_DOCS})`,
  },
};

export const cacheDir = (home) => path.join(home, 'cache');
const trivyCache = (home) => path.join(cacheDir(home), 'trivy');
export const semgrepRules = (home) => path.join(cacheDir(home), 'semgrep', 'default.yml');

export function trivyDatabaseDate(home) {
  try {
    const { UpdatedAt } = JSON.parse(readFileSync(path.join(trivyCache(home), 'db', 'metadata.json'), 'utf8'));
    return new Date(UpdatedAt).toISOString().slice(0, 10);
  } catch {
    return null;
  }
}

export const semgrepRulesDate = (home) => (existsSync(semgrepRules(home)) ? statSync(semgrepRules(home)).mtime.toISOString().slice(0, 10) : null);

export const TOOLS = {
  gitleaks: {
    finds: 'secrets',
    prepare: ({ root, report }) => ({
      args: ['dir', root, '--config', path.join(PLUGIN_ROOT, 'lib', 'deterministic', 'gitleaks.toml'), '--redact', '--ignore-gitleaks-allow',
        '--no-banner', '--log-level', 'error', '--exit-code', '0', '--report-format', 'sarif', '--report-path', report],
      notes: [],
    }),
  },
  trivy: {
    finds: 'vulnerable dependencies, configuration mistakes and secrets',
    prepare: ({ root, report, home }) => {
      const date = trivyDatabaseDate(home);
      return {
        args: ['fs', '--scanners', date ? 'vuln,misconfig,secret' : 'misconfig,secret', '--cache-dir', trivyCache(home), '--skip-db-update',
          '--skip-java-db-update', '--skip-check-update', '--skip-version-check', '--offline-scan', '--disable-telemetry', '--quiet',
          '--skip-dirs', '**/node_modules', '--timeout', '15m', '--format', 'sarif', '--output', report, root],
        notes: [date ? `Vulnerability database of ${date}.` : 'Dependencies were not checked: the vulnerability database is not downloaded.'],
      };
    },
    download: { what: 'the Trivy vulnerability database', disk: '2 GB', hosts: ['mirror.gcr.io', 'ghcr.io'] },
    downloadArgs: (home) => ['fs', '--download-db-only', '--cache-dir', trivyCache(home), '--disable-telemetry', '--skip-version-check', '--quiet'],
  },
  semgrep: {
    finds: 'unsafe code patterns',
    prepare: ({ root, report, home }) => {
      const date = semgrepRulesDate(home);
      if (!date) return { skip: 'The Semgrep rules are not downloaded.' };
      return {
        args: ['scan', '--config', semgrepRules(home), '--no-rewrite-rule-ids', '--oss-only', '--metrics', 'off', '--disable-version-check',
          '--disable-nosem', '--quiet', '--sarif', '--output', report, root],
        notes: [`Rules of ${date}. Test folders are skipped by default.`],
      };
    },
    // Python on Windows would otherwise read the rules in the local code page.
    env: { SEMGREP_SEND_METRICS: 'off', SEMGREP_ENABLE_VERSION_CHECK: '0', PYTHONUTF8: '1' },
    download: { what: 'the free Semgrep rules (p/default)', disk: '3 MB', hosts: ['semgrep.dev'] },
    rulesUrl: 'https://semgrep.dev/c/p/default',
  },
};

export function installGuide(name, platform = process.platform) {
  const { page, ...commands } = INSTALL[name];
  return { commands: commands[platform] ?? commands.other, page };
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
