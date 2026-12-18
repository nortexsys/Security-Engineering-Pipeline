// Turns hook events into usage log lines.
//
// Transcripts are written asynchronously and a subagent can be resumed, so every
// event re-reads the transcripts this session knows about and logs only the
// responses that are not in the log yet.

import { existsSync } from 'node:fs';
import { sleep } from '../files.mjs';
import { projectId } from '../project-id.mjs';
import { sepHome } from '../paths.mjs';
import { appendEntries } from './ledger.mjs';
import { loadPricing, responseCost } from './pricing.mjs';
import { hasSession, updateSession } from './session.mjs';
import { readTranscript } from './transcript.mjs';

export const AGENT_PREFIX = 'security-engineering-pipeline:';
const SETTLE_MS = 2_000;

// Waits, up to a limit, until the transcript contains the final message.
function settle(file, finalText, limit) {
  if (!finalText) return;
  const wanted = finalText.trim();
  const deadline = Date.now() + limit;
  while (Date.now() < deadline) {
    if (existsSync(file) && readTranscript(file).texts.some((text) => text.trim() === wanted)) return;
    sleep(100);
  }
}

const runAt = (runs, ts) => runs.find((run) => ts >= run.started && (run.ended === null || ts <= run.ended));

function summarize(responses, pricing, base) {
  const byModel = new Map();
  for (const { model, usage } of responses) {
    const line = byModel.get(model) ?? {
      ...base, model, responses: 0, input: 0, output: 0, cache_write: 0, cache_write_1h: 0, cache_read: 0, usd_equiv: 0,
    };
    line.responses += 1;
    line.input += usage.input;
    line.output += usage.output;
    line.cache_write += usage.cache_write_5m + usage.cache_write_1h;
    line.cache_write_1h += usage.cache_write_1h;
    line.cache_read += usage.cache_read;
    const cost = responseCost(pricing, model, usage);
    line.usd_equiv = cost === null || line.usd_equiv === null ? null : line.usd_equiv + cost;
    byModel.set(model, line);
  }
  return [...byModel.values()].map((line) => ({
    ...line,
    usd_equiv: line.usd_equiv === null ? null : Number(line.usd_equiv.toFixed(6)),
  }));
}

const label = (run, project) => ({
  run_id: run?.run_id ?? null,
  project: run?.project ?? project,
  command: run?.command ?? null,
});

function collect(state, mainTranscript, pricing) {
  const lines = [];
  for (const agent of Object.values(state.agents)) {
    if (!existsSync(agent.transcript)) continue;
    const all = [...readTranscript(agent.transcript).responses.values()];
    const fresh = all.filter(({ id }) => !agent.counted.includes(id));
    if (fresh.length === 0) continue;
    // An agent belongs to the run in which it was started.
    const run = runAt(state.runs, all[0].ts);
    lines.push(...summarize(fresh, pricing, { ...label(run, agent.project), agent: agent.name }));
    agent.counted.push(...fresh.map(({ id }) => id));
  }
  if (state.runs.length > 0 && mainTranscript && existsSync(mainTranscript)) {
    const { responses } = readTranscript(mainTranscript, { includeSidechains: false });
    const byRun = new Map();
    for (const response of responses.values()) {
      const run = runAt(state.runs, response.ts);
      if (!run || state.main.counted.includes(response.id)) continue;
      byRun.set(run, [...(byRun.get(run) ?? []), response]);
      state.main.counted.push(response.id);
    }
    // The main thread plays the security-lead while a run is open (DESIGN §3).
    for (const [run, fresh] of byRun) lines.push(...summarize(fresh, pricing, { ...label(run), agent: 'security-lead' }));
  }
  return lines;
}

// Handles one hook event and returns the lines it logged.
export function recordEvent(input, { home = sepHome(), settleMs = SETTLE_MS, now = new Date() } = {}) {
  const event = input.hook_event_name;
  const isAgent = event === 'SubagentStop';
  if (isAgent) {
    if (!input.agent_type?.startsWith(AGENT_PREFIX)) return [];
    if (!input.agent_id || !input.agent_transcript_path) throw new Error('SubagentStop without agent id or transcript');
    settle(input.agent_transcript_path, input.last_assistant_message, settleMs);
  } else {
    if ((event !== 'Stop' && event !== 'SessionEnd') || !hasSession(home, input.session_id)) return [];
    // SessionEnd has a budget of 1.5 s, so it does not wait.
    if (event === 'Stop') settle(input.transcript_path, input.last_assistant_message, settleMs);
  }
  const pricing = loadPricing(home);
  return updateSession(home, input.session_id, (state) => {
    if (isAgent) {
      state.agents[input.agent_id] ??= {
        name: input.agent_type.slice(AGENT_PREFIX.length),
        transcript: input.agent_transcript_path,
        project: projectId(input.cwd),
        counted: [],
      };
    }
    const lines = collect(state, isAgent ? null : input.transcript_path, pricing);
    if (!isAgent) {
      for (const run of state.runs) {
        if (run.ended === null && (run.closing || event === 'SessionEnd')) run.ended = now.getTime();
      }
    }
    appendEntries(home, lines, now);
    return lines;
  });
}
