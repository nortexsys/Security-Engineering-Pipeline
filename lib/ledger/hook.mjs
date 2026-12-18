#!/usr/bin/env node
// Hook entry point (SubagentStop, Stop, SessionEnd): reads the event from stdin.
// A failure exits with 1, which Claude Code reports without blocking the session.

import { readFileSync } from 'node:fs';
import { recordEvent } from './record.mjs';

try {
  recordEvent(JSON.parse(readFileSync(0, 'utf8')));
} catch (error) {
  console.error(`security-engineering-pipeline usage log: ${error.message}`);
  process.exitCode = 1;
}
