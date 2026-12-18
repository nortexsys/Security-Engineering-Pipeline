// API-equivalent cost. Prices come from pricing.json; a pricing.json in the data
// folder overrides single models and survives plugin updates.

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { PLUGIN_ROOT, sepHome } from '../paths.mjs';

const KINDS = ['input', 'output', 'cache_write_5m', 'cache_write_1h', 'cache_read'];

function load(file) {
  const { models } = JSON.parse(readFileSync(file, 'utf8'));
  for (const [model, price] of Object.entries(models ?? {})) {
    for (const rates of [price, price.long_prompt].filter(Boolean)) {
      const missing = KINDS.filter((kind) => !(Number.isFinite(rates[kind]) && rates[kind] >= 0));
      if (missing.length > 0) throw new Error(`${file}: ${model} needs a price for ${missing.join(', ')}`);
    }
  }
  return models ?? {};
}

export function loadPricing(home = sepHome()) {
  const custom = path.join(home, 'pricing.json');
  return { ...load(path.join(PLUGIN_ROOT, 'pricing.json')), ...(existsSync(custom) ? load(custom) : {}) };
}

// Cost of one response in USD, or null when the model has no known price.
export function responseCost(pricing, model, usage) {
  const base = model.replace(/\[.*\]$/, '');
  const price = pricing[base] ?? pricing[base.replace(/-\d{8}$/, '')];
  if (!price) return null;
  const prompt = usage.input + usage.cache_write_5m + usage.cache_write_1h + usage.cache_read;
  const rates = price.long_prompt && prompt > price.long_prompt.over_tokens ? price.long_prompt : price;
  const cost = KINDS.reduce((sum, kind) => sum + usage[kind] * rates[kind], 0) / 1e6;
  return usage.fast ? cost * (price.fast_multiplier ?? 1) : cost;
}
