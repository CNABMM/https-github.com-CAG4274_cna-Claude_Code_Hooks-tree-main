// System settings with bounds enforced by the system (FR-22); every change is audited (FR-23).
import { get, run } from './db.js';
import { audit } from './audit.js';

export const DEFS = {
  queue_threshold:            { def: 20,  min: 1,  max: 24,   help: 'A job starts only while running scans are below this (FR-10). Hard cap 24.' },
  per_user_queued:            { def: 5,   min: 1,  max: 50,   help: 'Max queued jobs per user (CAP-04).' },
  per_user_running:           { def: 2,   min: 1,  max: 10,   help: 'Max running jobs per user (CAP-04).' },
  max_targets_per_request:    { def: 50,  min: 1,  max: 500,  help: 'Max targets in one request (CAP-05).' },
  daily_target_limit:         { def: 200, min: 1,  max: 5000, help: 'Max targets per user per UTC day (CAP-05).' },
  batch_target_limit:         { def: 50,  min: 1,  max: 500,  help: 'Max targets in one batched launch (CAP-02).' },
  scan_time_limit_minutes:    { def: 240, min: 10, max: 480,  help: 'Scan marked failed after this long (FR-14). Hard cap 8 hours.' },
  results_wait_minutes:       { def: 15,  min: 1,  max: 120,  help: 'How long to wait for results to be indexed (RES-06).' },
  processing_timeout_minutes: { def: 45,  min: 5,  max: 240,  help: 'Processing fails after this long (lifecycle: Failed).' },
  max_queue_age_hours:        { def: 24,  min: 1,  max: 168,  help: 'Queued jobs expire after this age (OI-10).' },
  wait_notify_minutes:        { def: 15,  min: 1,  max: 240,  help: 'Notify the user once after this wait (FR-11).' },
  export_concurrency:         { def: 3,   min: 1,  max: 4,    help: 'Concurrent Tenable vulnerability exports (TEN-08).' },
  api_rate_limit_per_minute:  { def: 120, min: 10, max: 1000, help: 'Per-user portal API rate limit.' },
  batching_enabled:           { def: 1,   min: 0,  max: 1,    help: '1 = batch compatible queued jobs into one launch (CAP-02).' },
  queue_paused:               { def: 0,   min: 0,  max: 1,    help: 'Queue pause state (SEC-14).', hidden: true },
};

export function getSetting(key) {
  const row = get('SELECT value FROM settings WHERE key = ?', key);
  return row ? Number(row.value) : DEFS[key].def;
}

export const allSettings = () =>
  Object.fromEntries(Object.keys(DEFS).filter((k) => !DEFS[k].hidden).map((k) => [k, getSetting(k)]));

export function validateSetting(key, value) {
  const d = DEFS[key];
  if (!d) return `Unknown setting ${key}`;
  const n = Number(value);
  if (!Number.isInteger(n)) return `${key} must be a whole number`;
  if (n < d.min || n > d.max) return `${key} must be between ${d.min} and ${d.max}`;
  return null;
}

export function setSetting(key, value, actor, extra = {}) {
  const err = validateSetting(key, value);
  if (err) throw Object.assign(new Error(err), { status: 400 });
  const before = getSetting(key);
  run('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', key, String(value));
  audit(actor, 'SETTING_CHANGED', { detail: { key, before, after: Number(value), ...extra } });
}

export const queuePaused = () => getSetting('queue_paused') === 1;
