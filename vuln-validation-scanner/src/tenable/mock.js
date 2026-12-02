// Tenable simulator for development, demos and tests (TENABLE_MODE=mock). Never enabled in production.
// It mirrors the documented behaviour of the endpoints in the client allow list, over real HTTP:
//   X-ApiKeys "accessKey=..;secretKey=.." | launch -> {scan_uuid}, 429 (HTML) above 25 active scans | latest-status -> {status} only
//   /scans/count?active=true | /scans | /scanners | stop (409 unless pending/running/resuming) | force-stop
//   /vulns/export (uppercase states, last_found / scan_uuid filters, 409 for an identical in-progress export), status
//   QUEUED -> PROCESSING -> FINISHED, chunks served as application/octet-stream. Findings carry no scan.completed_at.
//
// Host behaviour is driven by the LAST DIGIT of the target IP (e.g. 10.20.1.10, 10.20.1.7):
//   0 -> vulnerable before, still vulnerable            -> Still open
//   2,4,6 -> vulnerable before, fixed now               -> Fixed
//   1,3,5 -> never vulnerable                           -> Not affected
//   7 -> unreachable (no scan data at all)              -> Not assessed (unreachable)
//   8 -> credentialed auth fails                        -> Not assessed (authentication failed) for credentialed profiles
//   9 -> two Tenable assets share this IP               -> Not assessed (ambiguous asset)
import express from 'express';
import crypto from 'node:crypto';
import { cfg } from '../config.js';

const BASELINE_DIGITS = new Set([0, 2, 4, 6, 7, 8, 9]);
const ACTIVE = new Set(['pending', 'initializing', 'running', 'resuming', 'pausing', 'paused', 'processing', 'publishing', 'stopping']);
const state = {
  scans: new Map(), // schedule_uuid -> def
  ipScans: new Map(), // ip -> last scan run touching it
  exports: new Map(), // export_uuid -> {polls, records, key}
  activeKeys: new Map(), // request key -> export_uuid while PROCESSING
  background: cfg.mock.backgroundRunning,
  failures: null, // {status, remaining, retryAfter}
  offlineScanners: new Set(),
  keys: { accessKey: 'mock-access', secretKey: 'mock-secret' },
};

function reset() {
  state.scans.clear(); state.ipScans.clear(); state.exports.clear(); state.activeKeys.clear();
  for (const [id, uuid] of [['101', 'mock-sched-101'], ['102', 'mock-sched-102'], ['201', 'mock-sched-201']])
    state.scans.set(uuid, { id, uuid, name: `Validation scan ${id}`, run: null });
  state.background = cfg.mock.backgroundRunning; state.failures = null; state.offlineScanners.clear();
}
reset();

const runStatus = (run) => {
  if (!run) return 'empty';
  if (run.stopped) return 'stopped';
  const el = Date.now() - run.startedAt;
  if (el < 1000) return 'pending';
  return el < cfg.mock.scanSeconds * 1000 ? 'running' : 'completed';
};
const completedAt = (run) => run.startedAt + cfg.mock.scanSeconds * 1000;
const assetUuid = (ip, n = 0) => crypto.createHash('md5').update(ip + n).digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12}).*/, '$1-$2-$3-$4-$5');
const digit = (ip) => Number(ip.split('.')[3]) % 10;
const findScan = (id) => [...state.scans.values()].find((x) => x.uuid === id || x.id === id);
const activeCount = () => state.background + [...state.scans.values()].filter((s) => ACTIVE.has(runStatus(s.run))).length;

const BASELINE_LAST_FOUND_FLOOR = 1000000001; // a last_found above this means "results for a recent run"
function buildRecords(filters, ips) {
  const plugins = (filters.plugin_id || []).map(Number);
  const states = (filters.state || []).map((s) => String(s).toUpperCase());
  const infoId = cfg.tenable.scanInfoPluginId; const authIds = cfg.tenable.authFailurePluginIds;
  const vulnId = plugins.find((p) => p !== infoId && !authIds.includes(p));
  const runMode = !!filters.scan_uuid || Number(filters.last_found || 0) > BASELINE_LAST_FOUND_FLOOR;
  const sinceMs = Number(filters.last_found || 0) * 1000;
  const out = [];
  const add = (ip, n, plugin, st, run, output) => {
    if (!plugins.includes(plugin) || !states.includes(st)) return;
    out.push({
      asset: { uuid: assetUuid(ip, n), ipv4: ip, hostname: `host-${ip.replaceAll('.', '-')}` },
      plugin: { id: plugin, name: `Plugin ${plugin}` }, port: { port: 0, protocol: 'TCP' }, state: st, severity: plugin === vulnId ? 'high' : 'info',
      scan: { uuid: run?.uuid ?? `baseline-${ip}`, schedule_uuid: run?.schedule ?? 'baseline', started_at: new Date(run?.startedAt ?? 0).toISOString() }, // no completed_at in the real schema
      first_found: new Date(Date.now() - 864e5).toISOString(), last_found: new Date().toISOString(), output,
    });
  };
  for (const ip of ips) {
    const d = digit(ip);
    if (!runMode) { // baseline-style export: findings currently open
      if (BASELINE_DIGITS.has(d) && vulnId) { add(ip, 0, vulnId, 'OPEN'); if (d === 9) add(ip, 1, vulnId, 'OPEN'); }
      continue;
    }
    const run = state.ipScans.get(ip);
    if (!run || runStatus(run) !== 'completed') continue;
    if (filters.scan_uuid && run.uuid !== filters.scan_uuid) continue;
    if (sinceMs && run.startedAt < sinceMs) continue;
    if (Date.now() < completedAt(run) + cfg.mock.indexLagSeconds * 1000) continue; // not yet indexed (RES-06)
    if (d === 7) continue;
    for (let n = 0; n < (d === 9 ? 2 : 1); n++) {
      add(ip, n, infoId, 'OPEN', run, `Nessus version : 10.x\nPlugin feed version : 202612020000\nCredentialed checks : ${d === 8 ? 'no' : 'yes'}\n`);
      if (d === 8) add(ip, n, authIds[0], 'OPEN', run, 'Authentication failure');
      if (d === 0 && vulnId) add(ip, n, vulnId, 'OPEN', run);
      if ([2, 4, 6].includes(d) && vulnId) add(ip, n, vulnId, 'FIXED', run);
    }
  }
  return out;
}

export function mockTenableRouter() {
  const r = express.Router();
  r.use(express.json());

  r.use((req, res, next) => {
    if (req.path.startsWith('/_admin')) return next();
    if (req.get('x-apikeys') !== `accessKey=${state.keys.accessKey};secretKey=${state.keys.secretKey}`) return res.status(401).json({ statusCode: 401, error: 'Unauthorized', message: 'Invalid credentials.' });
    if (state.failures && state.failures.remaining > 0) {
      state.failures.remaining--;
      if (state.failures.retryAfter !== undefined) res.set('Retry-After', String(state.failures.retryAfter));
      return res.status(state.failures.status).type('html').send('<html><body><h1>Injected failure</h1><center>nginx</center></body></html>');
    }
    next();
  });

  r.get('/scanners', (req, res) => res.json({ scanners: ['lab-scanner-1', 'lab-scanner-2'].map((name, i) => ({
    id: i + 1, uuid: crypto.randomUUID(), name, status: state.offlineScanners.has(name) ? 'off' : 'on', group: false, groups: [{ name: 'lab-group', uuid: 'grp-1' }], linked: 1, loaded_plugin_set: '202612020000' })) }));

  r.get('/scans/count', (req, res) => res.json({ count: req.query.active === 'true' ? activeCount() : state.scans.size + state.background }));

  r.get('/scans', (req, res) => {
    const scans = [...state.scans.values()].map((s) => ({
      id: Number(s.id), uuid: crypto.createHash('md5').update(s.uuid).digest('hex'), schedule_uuid: s.uuid, name: s.name, status: runStatus(s.run), enabled: true,
      creation_date: s.run ? Math.floor(s.run.startedAt / 1000) : 0, last_modification_date: s.run ? Math.floor(s.run.startedAt / 1000) : 0 }));
    for (let i = 0; i < state.background; i++) scans.push({ id: 900000 + i, uuid: `bg-${i}`, schedule_uuid: `bg-${i}`, name: 'VM scheduled scan', status: 'running', enabled: true });
    res.json({ scans, folders: [], timestamp: Math.floor(Date.now() / 1000) });
  });

  r.post('/scans/:id/launch', (req, res) => {
    const s = findScan(req.params.id);
    if (!s) return res.status(404).json({ error: 'Scan not found' });
    const targets = req.body?.alt_targets;
    if (!Array.isArray(targets) || !targets.length) return res.status(400).json({ statusCode: 400, error: 'Bad Request', message: 'alt_targets required' });
    if (activeCount() >= 25) return res.status(429).type('html').send('<h1>429 Too Many Requests</h1><center>nginx</center>'); // documented 25-active-scan limit
    if (ACTIVE.has(runStatus(s.run))) return res.status(409).json({ error: 'scan already running' }); // undocumented in the real API; defensive
    const run = { uuid: crypto.randomUUID(), startedAt: Date.now(), targets, schedule: s.uuid, stopped: false };
    s.run = run;
    for (const ip of targets) state.ipScans.set(ip, run);
    res.json({ scan_uuid: run.uuid });
  });

  r.get('/scans/:id/latest-status', (req, res) => {
    const s = findScan(req.params.id);
    if (!s) return res.status(404).json({ error: 'Scan not found' });
    res.json({ status: runStatus(s.run) }); // only {status}, as documented
  });

  r.post('/scans/:id/stop', (req, res) => {
    const s = findScan(req.params.id);
    if (!s) return res.status(404).json({ error: 'Scan not found' });
    if (!['pending', 'running', 'resuming'].includes(runStatus(s.run))) return res.status(409).json({ error: 'Scan cannot be stopped in its current state' });
    s.run.stopped = true; res.json({});
  });
  r.post('/scans/:id/force-stop', (req, res) => {
    const s = findScan(req.params.id);
    if (!s) return res.status(404).json({ error: 'Scan not found' });
    if (!['stopping', 'publishing'].includes(runStatus(s.run))) return res.status(409).json({ error: 'Scan cannot be force-stopped in its current state' });
    s.run.stopped = true; res.json({});
  });

  r.post('/vulns/export', (req, res) => {
    const f = req.body?.filters || {};
    if (req.body?.num_assets !== undefined && (req.body.num_assets < 50 || req.body.num_assets > 5000)) return res.status(400).json({ statusCode: 400, error: 'Bad Request', message: 'num_assets out of range' });
    const ips = (req.get('x-mock-targets') || '').split(',').filter(Boolean);
    const key = JSON.stringify([f, ips]);
    const active = state.activeKeys.get(key);
    if (active && state.exports.get(active)?.polls < 3) return res.status(409).json({ active_job_id: active, failure_reason: 'duplicate export' });
    const id = crypto.randomUUID();
    state.exports.set(id, { polls: 0, records: buildRecords(f, ips), key });
    state.activeKeys.set(key, id);
    res.json({ export_uuid: id });
  });
  r.get('/vulns/export/:id/status', (req, res) => {
    const e = state.exports.get(req.params.id); if (!e) return res.status(404).json({ error: 'Export not found' });
    e.polls++;
    const status = e.polls < 2 ? 'QUEUED' : e.polls < 3 ? 'PROCESSING' : 'FINISHED';
    if (status === 'FINISHED') state.activeKeys.delete(e.key);
    res.json({ uuid: req.params.id, status, chunks_available: status === 'FINISHED' ? [1] : [], chunks_failed: [], chunks_cancelled: [], total_chunks: 1 });
  });
  r.get('/vulns/export/:id/chunks/:n', (req, res) => {
    const e = state.exports.get(req.params.id); if (!e || e.polls < 3) return res.status(e ? 400 : 404).json({ error: 'chunk not available' });
    res.type('application/octet-stream').send(JSON.stringify(e.records)); // real API declares octet-stream
  });

  // Test / demo controls
  r.post('/_admin/background', (req, res) => { state.background = Number(req.body.count) || 0; res.json({ ok: true }); });
  r.post('/_admin/fail', (req, res) => { state.failures = { status: Number(req.body.status) || 429, remaining: Number(req.body.count) || 1, retryAfter: req.body.retryAfter }; res.json({ ok: true }); });
  r.post('/_admin/scanner', (req, res) => { req.body.offline ? state.offlineScanners.add(req.body.name) : state.offlineScanners.delete(req.body.name); res.json({ ok: true }); });
  r.post('/_admin/reset', (req, res) => { reset(); res.json({ ok: true }); });
  r.post('/_admin/rotate', (req, res) => { mockRotateKeys(); res.json({ ok: true }); });
  return r;
}

export const mockKeys = () => state.keys;
export const mockRotateKeys = () => { state.keys = { accessKey: 'mock-access-' + crypto.randomBytes(3).toString('hex'), secretKey: 'mock-secret-' + crypto.randomBytes(3).toString('hex') }; };
export const mockSeedProfiles = () => [
  { name: 'Java4Shell Validation', description: 'Checks for the Java4Shell vulnerability (lab simulator)', scan_defs: [{ scan_id: '101', schedule_uuid: 'mock-sched-101' }, { scan_id: '102', schedule_uuid: 'mock-sched-102' }], plugin_ids: [100001, 100002], scanner_group: 'lab-group', credentialed: 0 },
  { name: 'Credentialed OpenSSH Validation', description: 'Credentialed check (lab simulator)', scan_defs: [{ scan_id: '201', schedule_uuid: 'mock-sched-201' }], plugin_ids: [100010], scanner_group: 'lab-group', credentialed: 1 },
];
