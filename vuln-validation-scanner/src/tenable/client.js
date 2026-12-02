// Tenable Vulnerability Management API client (https://developer.tenable.com).
//  - TEN-06: only the allow-listed endpoints can be called; anything else is blocked in code.
//  - TEN-07: retries 429/5xx with exponential backoff (honouring Retry-After when present); callers pause the queue on exhaustion.
//  - TEN-08: vulnerability exports are limited by a concurrency semaphore; identical in-flight exports are shared.
//  - TEN-01: one service account, keys sent in X-ApiKeys, obtained only from the secrets manager (SEC-03).
//
// Documented behaviour this client relies on (verified against developer.tenable.com, Dec 2026):
//  * X-ApiKeys format is "accessKey=ACCESS_KEY;secretKey=SECRET_KEY" (no spaces, no trailing semicolon).
//  * POST /scans/{scan_id}/launch: scan_id may be the schedule_uuid (recommended) or the numeric id; body {alt_targets:[...]};
//    200 -> {scan_uuid}. 429 is returned for rate limiting AND for >25 active scans per container; the 429 body is HTML.
//  * GET /scans/{scan_id}/latest-status -> {status} only (no run id). Status enum: aborted, canceled, completed, empty, imported,
//    initializing, pausing, paused, pending, processing, publishing, resuming, running, stopped, stopping.
//  * GET /scans/count?active=true -> {count}. GET /scans -> {scans:[{id, uuid, schedule_uuid, status, ...}]}.
//  * GET /scanners -> {scanners:[{id, name, status:"on"|"off", groups:[{name,uuid}], loaded_plugin_set, ...}]} (needs Scan Manager role).
//  * POST /scans/{id}/stop works only for pending/running/resuming (else 409); stopping/publishing need force-stop.
//  * POST /vulns/export {num_assets(50-5000), include_plugin_output, filters:{plugin_id, state[OPEN|REOPENED|FIXED], last_found,
//    scan_uuid, cidr_range, ...}} -> {export_uuid}; 409 {active_job_id} for an identical in-progress export; GET .../status ->
//    {status: QUEUED|PROCESSING|FINISHED|CANCELLED|ERROR, chunks_available, chunks_failed, ...}; GET .../chunks/{id} -> JSON array
//    (served as application/octet-stream; 400 until ready; expires after 24 h). With no time filter only the last 30 days are returned.
import { cfg } from '../config.js';
import { egressFetch } from '../egress.js';
import { secrets } from '../secrets.js';
import { sleep, canonicalJson } from '../util.js';
import { inc } from '../metrics.js';
import { alertEvent } from '../audit.js';
import { getSetting } from '../settings.js';

const ID = '[A-Za-z0-9_.-]+';
// Endpoint allow list. The SEC-14 entries (stop, force-stop) are NOT in TEN-02..05, but the kill switch cannot work without
// them - see README "Spec gaps". Remove them to enforce TEN-06 literally.
export const ALLOWED_ENDPOINTS = [
  { tag: 'TEN-02', method: 'POST', re: new RegExp(`^/scans/${ID}/launch$`) },
  { tag: 'TEN-03', method: 'GET', re: new RegExp(`^/scans/${ID}/latest-status$`) },
  { tag: 'TEN-04', method: 'GET', re: /^\/scanners$/ },
  { tag: 'TEN-04', method: 'GET', re: /^\/scans$/ },
  { tag: 'TEN-04', method: 'GET', re: /^\/scans\/count$/ },
  { tag: 'TEN-05', method: 'POST', re: /^\/vulns\/export$/ },
  { tag: 'TEN-05', method: 'GET', re: new RegExp(`^/vulns/export/${ID}/status$`) },
  { tag: 'TEN-05', method: 'GET', re: new RegExp(`^/vulns/export/${ID}/chunks/\\d+$`) },
  { tag: 'SEC-14', method: 'POST', re: new RegExp(`^/scans/${ID}/stop$`) },
  { tag: 'SEC-14', method: 'POST', re: new RegExp(`^/scans/${ID}/force-stop$`) },
];

/** Scan statuses that count toward Tenable's 25-active-scan limit (per the launch docs). */
export const ACTIVE_SCAN_STATUSES = new Set(['pending', 'initializing', 'running', 'resuming', 'pausing', 'paused', 'processing', 'publishing', 'stopping']);
/** Terminal statuses that mean the run will not produce results. */
export const DEAD_SCAN_STATUSES = new Set(['aborted', 'canceled', 'cancelled', 'stopped', 'empty', 'imported']);

export class TenableError extends Error {
  constructor(msg, { status, retriable = false, exhausted = false, body } = {}) { super(msg); this.name = 'TenableError'; this.status = status; this.retriable = retriable; this.exhausted = exhausted; this.body = body; }
}
export class BlockedCallError extends Error {}

export function isAllowed(method, path) {
  const p = path.split('?')[0];
  return ALLOWED_ENDPOINTS.some((e) => e.method === method && e.re.test(p));
}

class Semaphore {
  constructor() { this.active = 0; this.waiters = []; }
  async acquire(limit) {
    while (this.active >= limit()) await new Promise((r) => this.waiters.push(r));
    this.active++;
  }
  release() { this.active--; this.waiters.shift()?.(); }
}
const exportSem = new Semaphore();
const inflightExports = new Map();

export function baseUrl() {
  return cfg.tenable.mode === 'mock' ? `${cfg.baseUrl}/mock-tenable` : cfg.tenable.baseUrl;
}

async function request(method, path, { body, ctx = 'system', hints } = {}) {
  if (!isAllowed(method, path)) {
    inc('tenable_blocked');
    alertEvent('TENABLE_CALL_BLOCKED', { method, path, ctx });
    throw new BlockedCallError(`Tenable endpoint ${method} ${path} is not permitted (TEN-06)`);
  }
  let lastErr;
  for (let attempt = 0; attempt < cfg.tenable.maxAttempts; attempt++) {
    const last = attempt === cfg.tenable.maxAttempts - 1;
    let res;
    try {
      const { accessKey, secretKey } = await secrets().getTenableKeys();
      inc('tenable_requests');
      res = await egressFetch(baseUrl() + path, {
        method,
        headers: {
          'X-ApiKeys': `accessKey=${accessKey};secretKey=${secretKey}`, // documented format: no spaces, no trailing ;
          accept: 'application/json',
          'user-agent': 'VulnerabilityValidationScanner/0.1',
          ...(body ? { 'content-type': 'application/json' } : {}),
          ...(hints ? { 'X-Mock-Targets': hints.join(',') } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch (e) {
      if (String(e.message).startsWith('EGRESS_BLOCKED')) throw e;
      inc('tenable_errors');
      lastErr = new TenableError(`Network error: ${e.message}`, { retriable: true });
      if (!last) { await sleep(cfg.tenable.backoffBaseMs * 2 ** attempt + Math.random() * 250); continue; }
      break;
    }
    if (res.ok) {
      const text = await res.text(); // chunks are served as application/octet-stream, so parse the body ourselves
      return text ? JSON.parse(text) : null;
    }
    const retriable = res.status === 429 || res.status >= 500;
    inc('tenable_errors');
    if (res.status === 429) inc('tenable_429'); else if (res.status >= 500) inc('tenable_5xx');
    // Error bodies vary: {statusCode,error,message}, {error}, or HTML (429). Parse defensively.
    let errBody; try { errBody = JSON.parse(await res.text()); } catch { /* HTML or empty */ }
    lastErr = new TenableError(`Tenable ${method} ${path.split('?')[0]} -> HTTP ${res.status}`, { status: res.status, retriable, body: errBody });
    if (!retriable) throw lastErr; // other 4xx are not worth retrying
    if (!last) {
      const ra = Number(res.headers.get('retry-after')); // not documented, honour it when present
      await sleep(Number.isFinite(ra) && ra > 0 ? ra * 1000 : cfg.tenable.backoffBaseMs * 2 ** attempt + Math.random() * 250);
    }
  }
  lastErr.exhausted = true;
  throw lastErr;
}

const q = encodeURIComponent;

async function runExport(filters, ctx, hints) {
  await exportSem.acquire(() => getSetting('export_concurrency'));
  try {
    let id;
    try {
      ({ export_uuid: id } = await request('POST', '/vulns/export', { body: { num_assets: 500, include_plugin_output: true, filters }, ctx, hints }));
    } catch (e) {
      if (e.status === 409 && e.body?.active_job_id) id = e.body.active_job_id; // identical export already running: share it
      else throw e;
    }
    const deadline = Date.now() + cfg.tenable.exportTimeoutMs;
    let status;
    for (;;) {
      status = await request('GET', `/vulns/export/${q(id)}/status`, { ctx });
      if (status.status === 'FINISHED') break;
      if (status.status === 'ERROR' || status.status === 'CANCELLED') throw new TenableError(`Export ${status.status}: ${status.reason || 'no reason given'}`, { retriable: true });
      if (Date.now() > deadline) throw new TenableError('Export timed out', {});
      await sleep(cfg.tenable.exportPollMs); // QUEUED / PROCESSING
    }
    if ((status.chunks_failed || []).length || (status.chunks_cancelled || []).length) throw new TenableError(`Export had failed chunks: ${status.reason || ''}`, { retriable: true });
    const out = [];
    for (const chunk of status.chunks_available || []) { // chunk ids may be non-sequential
      let recs;
      for (let i = 0; ; i++) {
        try { recs = await request('GET', `/vulns/export/${q(id)}/chunks/${Number(chunk)}`, { ctx }); break; } catch (e) {
          if (e.status === 400 && i < 5) { await sleep(cfg.tenable.exportPollMs); continue; } // chunk not ready yet
          throw e;
        }
      }
      out.push(...recs);
    }
    return out;
  } finally { exportSem.release(); }
}

export const tenable = {
  /** TEN-02. Returns the run's scan_uuid. */
  async launch(scanId, ips, ctx) {
    const r = await request('POST', `/scans/${q(scanId)}/launch`, { body: { alt_targets: ips }, ctx });
    return r.scan_uuid;
  },
  /** TEN-03 -> { status } (the endpoint does not return a run id). */
  latestStatus: (scanId, ctx) => request('GET', `/scans/${q(scanId)}/latest-status`, { ctx }),
  /** TEN-04 */
  async scanners(ctx = 'system:capacity') { return (await request('GET', '/scanners', { ctx })).scanners || []; },
  async scans(ctx = 'system:capacity') { return (await request('GET', '/scans', { ctx })).scans || []; },
  async activeScanCount(ctx = 'system:capacity') { return Number((await request('GET', '/scans/count?active=true', { ctx })).count); },
  /** SEC-14. stop only works for pending/running/resuming; stopping/publishing scans need force-stop. */
  async stop(scanId, ctx) {
    try { return await request('POST', `/scans/${q(scanId)}/stop`, { ctx }); } catch (e) {
      if (e.status !== 409) throw e;
      const st = await request('GET', `/scans/${q(scanId)}/latest-status`, { ctx });
      if (['stopping', 'publishing'].includes(String(st.status).toLowerCase())) return request('POST', `/scans/${q(scanId)}/force-stop`, { ctx });
      return null; // already finished / paused: nothing the stop endpoint can do
    }
  },

  /**
   * TEN-05/TEN-08: vulnerability export. States are passed explicitly (RES-05). Returns records restricted to `ips`
   * (other assets' data is discarded immediately).
   *  - lastFound: unix seconds; gives an explicit time window (the default window is only the last 30 days).
   *  - scanUuid:  limit to findings most recently discovered by that scan run.
   * Identical in-flight exports are shared (Tenable rejects duplicates with 409).
   */
  async exportVulns({ pluginIds, states, lastFound, scanUuid, ips, ctx }) {
    const filters = { plugin_id: pluginIds, state: states.map((s) => s.toUpperCase()) };
    if (lastFound) filters.last_found = lastFound;
    if (scanUuid) filters.scan_uuid = scanUuid;
    const hints = cfg.tenable.mode === 'mock' ? ips : undefined;
    const key = canonicalJson(filters) + (hints ? `|${[...hints].sort()}` : '');
    let p = inflightExports.get(key);
    if (!p) { p = runExport(filters, ctx, hints).finally(() => inflightExports.delete(key)); inflightExports.set(key, p); }
    const wanted = new Set(ips);
    return (await p).filter((r) => wanted.has(r.asset?.ipv4));
  },
};
