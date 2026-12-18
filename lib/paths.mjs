// Locations of the plugin and of its private data folder (DESIGN §5).

import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export function sepHome(env = process.env) {
  return path.resolve(env.SEP_HOME || path.join(homedir(), '.security-engineering-pipeline'));
}

// True when the given module is the script being run. Compares real paths, since
// the plugin may be installed through a symlink.
export function isMain(moduleUrl) {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(moduleUrl));
  } catch {
    return false;
  }
}
