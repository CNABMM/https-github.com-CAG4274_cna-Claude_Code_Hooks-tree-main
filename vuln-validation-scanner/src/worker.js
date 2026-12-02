// Queue worker: capacity checks, batching, launch, polling, result processing, reconciliation.
// All state lives in SQLite, so a restart loses nothing (NFR-02) and never relaunches blindly (NFR-04).
import { all, get, run, tx } from './db.js';
import { cfg } from './config.js';
import { audit, alertEvent } from './audit.js';
import { getSetting, setSetting, queuePaused } from './settings.js';
import { tenable, TenableError, BlockedCallError, ACTIVE_SCAN_STATUSES, DEAD_SCAN_STATUSES } from './tenable/client.js';
import { setStatus, storeReport, userJobCounts } from './jobs.js';
import { classifyTarget, countResults, feedVersion, REASON_TEXT, RESULTS } from './results.js';
import { mail } from './notify.js';
import { inc } from './metrics.js';
import { uuid, now, parseCidr, ipInRange } from './util.js';

const ACTIVE_TEN = ACTIVE_SCAN_STATUSES; // statuses that count toward Tenable's 25-active-scan limit
export const capacityState = { checked_at: null, running: null, threshold: null, scanners_online: null, plugin_set: null, error: null };

const inFlightLaunch = new Set();
// Without a time filter Tenable only exports findings from the last 30 days; the baseline must see older open findings too.
const BASELINE_LAST_FOUND = 1000000000; // 2001-09-09, 10 digits (the docs use 10-digit unix seconds)
const minutesAgo = (iso) => (Date.now() - Date.parse(iso)) / 60000;
const unix = (iso) => Math.floor(Date.parse(iso) / 1000);

export const loadProfile = (id) => {
  const p = get('SELECT * FROM profiles WHERE id = ?', id);
  if (!p) return null;
  return { ...p, scan_defs: JSON.parse(p.scan_defs), plugin_ids: JSON.parse(p.plugin_ids) };
};
const jobTargets = (jobId) => all('SELECT * FROM job_targets WHERE job_id = ? ORDER BY id', jobId);

// ---------------------------------------------------------------- queue controls (SEC-14)
export function pauseQueue(reason, actor = null) {
  if (queuePaused()) return false;
  setSetting('queue_paused', 1, actor, { reason });
  alertEvent('QUEUE_PAUSED', { reason }, actor); // LOG-02
  mail.adminAlert('Queue paused', `The validation scan queue was paused.\nReason: ${reason}\n`);
  return true;
}
export function resumeQueue(actor) { if (queuePaused()) setSetting('queue_paused', 0, actor, { reason: 'resumed' }); }

function onTenableFailure(e, where) {
  if (e instanceof BlockedCallError) { console.error(e.message); return; }
  if (e instanceof TenableError && (e.exhausted || e.status === 401 || e.status === 403)) {
    pauseQueue(`Tenable API failure during ${where}: ${e.message}`); // TEN-07 / AC-10
  } else console.error(`[worker] ${where}:`, e.message);
}

// ---------------------------------------------------------------- failure helper
function failJobs(jobIds, code, detail, note) {
  for (const id of jobIds) {
    const j = get('SELECT * FROM jobs WHERE id = ?', id);
    if (!j || !['Queued', 'Running', 'Processing'].includes(j.status)) continue;
    const upd = setStatus(id, 'Failed', { note: note || detail, fields: { failure_code: code, failure_detail: detail } });
    inc('jobs_failed');
    mail.failed(upd, detail);
  }
}

// ---------------------------------------------------------------- blackouts (SEC-15)
export function activeBlackouts() {
  const t = now();
  return all('SELECT * FROM blackouts WHERE starts_at <= ? AND ends_at > ?', t, t);
}
const blockedByBlackout = (ips, blackouts) => blackouts.some((b) => b.scope === 'global' || ips.some((ip) => { const r = parseCidr(b.cidr); return r && ipInRange(ip, r); }));

// ---------------------------------------------------------------- housekeeping
function expireStaleJobs() {
  const cutoff = new Date(Date.now() - getSetting('max_queue_age_hours') * 3600e3).toISOString();
  for (const j of all("SELECT * FROM jobs WHERE status = 'Queued' AND created_at < ?", cutoff)) {
    mail.expired(setStatus(j.id, 'Expired', { note: 'Maximum queue age exceeded' }));
  }
}
function notifyWaiting() {
  const mins = getSetting('wait_notify_minutes');
  for (const j of all("SELECT * FROM jobs WHERE status = 'Queued' AND wait_notified = 0")) {
    if (minutesAgo(j.created_at) >= mins) { run('UPDATE jobs SET wait_notified = 1 WHERE id = ?', j.id); mail.waiting(j, mins); } // FR-11: once
  }
}
let lastProfileSweep = 0;
function expireProfiles() {
  if (Date.now() - lastProfileSweep < 3600e3) return;
  lastProfileSweep = Date.now();
  const today = now().slice(0, 10);
  for (const p of all("SELECT id, name FROM profiles WHERE status = 'active' AND next_review_date < ?", today)) {
    run("UPDATE profiles SET status = 'retired', updated_at = ? WHERE id = ?", now(), p.id);
    audit(null, 'PROFILE_AUTO_RETIRED', { detail: { profile: p.name, reason: 'review lapsed' } }); // FR-21
  }
}

// ---------------------------------------------------------------- baseline (RES-01)
async function captureBaselines() {
  const jobs = all("SELECT * FROM jobs WHERE status = 'Queued' AND baseline_status = 'pending' ORDER BY created_at LIMIT 10");
  await Promise.all(jobs.map(async (job) => {
    const profile = loadProfile(job.profile_id);
    const targets = jobTargets(job.id);
    try {
      const recs = await tenable.exportVulns({ pluginIds: profile.plugin_ids, states: ['OPEN', 'REOPENED'], lastFound: BASELINE_LAST_FOUND, ips: targets.map((t) => t.ip), ctx: `job:${job.id}:baseline` });
      tx(() => {
        for (const t of targets) {
          const mine = recs.filter((r) => r.asset?.ipv4 === t.ip);
          const found = mine.some((r) => profile.plugin_ids.includes(r.plugin?.id) && ['OPEN', 'REOPENED'].includes(String(r.state).toUpperCase()));
          run('UPDATE job_targets SET baseline_found = ?, baseline_assets = ? WHERE id = ?', found ? 1 : 0, JSON.stringify([...new Set(mine.map((r) => r.asset?.uuid).filter(Boolean))]), t.id);
        }
        run("UPDATE jobs SET baseline_status = 'done' WHERE id = ?", job.id);
      });
      audit(null, 'BASELINE_CAPTURED', { jobId: job.id });
    } catch (e) {
      const attempts = job.baseline_attempts + 1;
      run('UPDATE jobs SET baseline_attempts = ? WHERE id = ?', attempts, job.id);
      onTenableFailure(e, 'baseline export');
      if (attempts >= 5) failJobs([job.id], 'BASELINE_FAILED', 'Could not record the pre-scan baseline from Tenable');
    }
  }));
}

// ---------------------------------------------------------------- capacity (FR-09/10, TEN-04)
async function checkCapacity() {
  const [scanners, scans, running] = await Promise.all([tenable.scanners(), tenable.scans(), tenable.activeScanCount()]); // TEN-04
  Object.assign(capacityState, { checked_at: now(), running, threshold: getSetting('queue_threshold'), scanners_online: scanners.filter((s) => s.status === 'on').length, plugin_set: scanners.find((s) => s.status === 'on' && s.loaded_plugin_set)?.loaded_plugin_set ?? null, error: null });
  return { scanners, scans, running };
}
const scannersFor = (profile, scanners) => scanners.filter((s) => s.group === profile.scanner_group || s.name === profile.scanner_group || (s.groups || []).some((g) => g.name === profile.scanner_group));

// ---------------------------------------------------------------- launch (FR-13, CAP-01..05)
async function launchJobs() {
  if (queuePaused()) return;
  const candidates = all("SELECT * FROM jobs WHERE status = 'Queued' AND baseline_status = 'done' ORDER BY created_at, id");
  if (!candidates.length) return;
  let cap;
  try { cap = await checkCapacity(); } catch (e) { capacityState.error = e.message; onTenableFailure(e, 'capacity check'); return; }

  const threshold = getSetting('queue_threshold');
  const perUserRunning = getSetting('per_user_running');
  const batchLimit = getSetting('batch_target_limit');
  const blackouts = activeBlackouts();
  const busyDefs = new Set(all("SELECT scan_id FROM batches WHERE status IN ('launching','running')").map((b) => b.scan_id)); // CAP-01
  for (const s of cap.scans) if (ACTIVE_TEN.has(String(s.status).toLowerCase())) { busyDefs.add(String(s.id)); busyDefs.add(String(s.schedule_uuid)); }
  const claimed = new Set();
  const userRunning = {}; // cid -> running jobs including those launched this tick
  const runningFor = (cid) => (userRunning[cid] ??= userJobCounts(cid).running);
  let running = cap.running;

  for (const job of candidates) {
    if (claimed.has(job.id)) continue;
    if (running >= threshold) break; // FR-10
    const profile = loadProfile(job.profile_id);
    if (!profile || (profile.status !== 'active' && !job.is_test_run)) { failJobs([job.id], 'PROFILE_UNAVAILABLE', 'The scan profile was retired before the job could start'); continue; }
    if (runningFor(job.requester_cid) >= perUserRunning) continue; // CAP-04
    const myTargets = jobTargets(job.id);
    if (blockedByBlackout(myTargets.map((t) => t.ip), blackouts)) continue; // SEC-15
    if (!scannersFor(profile, cap.scanners).some((s) => s.status === 'on')) continue; // FR-10
    const def = profile.scan_defs.find((d) => !busyDefs.has(String(d.scan_id)) && !busyDefs.has(String(d.schedule_uuid))); // CAP-01/03
    if (!def) continue;

    // CAP-02: batch compatible queued jobs
    const members = [job]; const ips = new Set(myTargets.map((t) => t.ip));
    claimed.add(job.id);
    const tentative = { [job.requester_cid]: runningFor(job.requester_cid) + 1 };
    if (getSetting('batching_enabled')) {
      for (const other of candidates) {
        if (claimed.has(other.id) || other.profile_id !== job.profile_id || other.is_test_run !== job.is_test_run) continue;
        const t = jobTargets(other.id).map((x) => x.ip);
        const extra = t.filter((ip) => !ips.has(ip));
        if (ips.size + extra.length > batchLimit) continue;
        if ((tentative[other.requester_cid] ?? runningFor(other.requester_cid)) >= perUserRunning) continue;
        if (blockedByBlackout(t, blackouts)) continue;
        members.push(other); claimed.add(other.id); extra.forEach((ip) => ips.add(ip));
        tentative[other.requester_cid] = (tentative[other.requester_cid] ?? runningFor(other.requester_cid)) + 1;
      }
    }
    // Persist intent BEFORE calling Tenable so a crash can be reconciled (NFR-04).
    const batchId = uuid();
    run("INSERT INTO batches(id, profile_id, scan_id, schedule_uuid, status, targets, job_ids, launched_intent_at) VALUES(?,?,?,?, 'launching', ?, ?, ?)",
      batchId, profile.id, def.scan_id, def.schedule_uuid, JSON.stringify([...ips]), JSON.stringify(members.map((m) => m.id)), now());
    inFlightLaunch.add(batchId);
    try {
      const history = await tenable.launch(def.schedule_uuid, [...ips], `batch:${batchId}`);
      markLaunched(batchId, def, history, members.map((m) => m.id));
      busyDefs.add(String(def.scan_id)); running++;
      for (const m of members) userRunning[m.requester_cid] = (userRunning[m.requester_cid] ?? 0) + 1;
    } catch (e) {
      const definitive = e instanceof TenableError && e.status && e.status >= 400 && e.status < 500 && e.status !== 429;
      if (definitive || e instanceof BlockedCallError) run('DELETE FROM batches WHERE id = ?', batchId); // launch did not happen; jobs stay queued
      // else: outcome unknown (timeout / 5xx) - leave 'launching' for reconcile to resolve without relaunching
      if (e instanceof TenableError && (e.status === 403 || e.status === 404)) { // scan disabled / not found: a profile problem, not an outage
        alertEvent('SCAN_DEFINITION_UNAVAILABLE', { scan_id: def.scan_id, status: e.status, profile: profile.name });
        failJobs(members.map((m) => m.id), 'SCAN_DEFINITION_UNAVAILABLE', `The Tenable scan definition for this profile is unavailable (HTTP ${e.status}). Contact the VM team.`);
      } else onTenableFailure(e, 'scan launch');
      if (e instanceof TenableError && e.status === 409) busyDefs.add(String(def.scan_id));
      if (queuePaused()) { inFlightLaunch.delete(batchId); return; }
    } finally { inFlightLaunch.delete(batchId); }
  }
}

function markLaunched(batchId, def, historyId, jobIds) {
  const t = now();
  tx(() => {
    run("UPDATE batches SET status = 'running', history_id = ?, started_at = ?, next_poll_at = ? WHERE id = ?", historyId, t, t, batchId);
    run('INSERT INTO scan_def_state(scan_id, last_scan_uuid, last_launched_at) VALUES(?,?,?) ON CONFLICT(scan_id) DO UPDATE SET last_scan_uuid = excluded.last_scan_uuid, last_launched_at = excluded.last_launched_at', String(def.scan_id), historyId, t);
    for (const id of jobIds) {
      const j = get('SELECT status FROM jobs WHERE id = ?', id);
      if (j?.status !== 'Queued') continue; // cancelled while launching
      setStatus(id, 'Running', { note: 'Scan launched', fields: { batch_id: batchId, tenable_scan_id: String(def.scan_id), tenable_history_id: historyId, started_at: t } });
      audit(null, 'SCAN_LAUNCHED', { jobId: id, tenableScanId: String(def.scan_id), detail: { history_id: historyId, batch: batchId } }); // LOG-01
    }
  });
  for (const id of jobIds) { const j = get('SELECT * FROM jobs WHERE id = ?', id); if (j.status === 'Running') mail.started(j); }
}

// ---------------------------------------------------------------- reconcile (NFR-04, NFR-05)
export async function reconcileLaunching() {
  for (const b of all("SELECT * FROM batches WHERE status = 'launching'")) {
    if (inFlightLaunch.has(b.id)) continue;
    if (Date.now() - Date.parse(b.launched_intent_at) < 30000) continue;
    try {
      // latest-status carries no run id, so use the scan list: a run that is active, or that started after we recorded our
      // intent to launch, means the launch happened. Its run id is unknown; results are then matched by schedule + start time.
      const scan = (await tenable.scans(`batch:${b.id}:reconcile`)).find((s) => String(s.id) === String(b.scan_id) || s.schedule_uuid === b.schedule_uuid);
      const lastRunStart = Math.max(Number(scan?.creation_date || 0), Number(scan?.last_modification_date || 0)) * 1000;
      if (scan && (ACTIVE_TEN.has(String(scan.status).toLowerCase()) || lastRunStart >= Date.parse(b.launched_intent_at) - 5000)) {
        // The launch did happen: adopt the run, never relaunch.
        markLaunched(b.id, { scan_id: b.scan_id }, null, JSON.parse(b.job_ids));
        audit(null, 'BATCH_ADOPTED', { tenableScanId: b.scan_id, detail: { batch: b.id, history_id: null } });
      } else {
        run('DELETE FROM batches WHERE id = ?', b.id); // the launch never happened; jobs are still Queued
        audit(null, 'BATCH_LAUNCH_ABANDONED', { tenableScanId: b.scan_id, detail: { batch: b.id } });
      }
    } catch (e) { onTenableFailure(e, 'reconcile'); }
  }
}

// ---------------------------------------------------------------- polling (FR-14/15, TEN-03)
const nextPoll = (seconds) => new Date(Date.now() + seconds * 1000 * (0.9 + Math.random() * 0.2)).toISOString(); // jitter +/-10%

async function pollRunning() {
  for (const b of all("SELECT * FROM batches WHERE status = 'running' AND next_poll_at <= ?", now())) {
    const jobIds = JSON.parse(b.job_ids);
    const activeIds = () => jobIds.filter((id) => get('SELECT status FROM jobs WHERE id = ?', id)?.status === 'Running');
    let st;
    try { st = await tenable.latestStatus(b.scan_id, `batch:${b.id}`); } catch (e) { onTenableFailure(e, 'status poll'); run('UPDATE batches SET next_poll_at = ? WHERE id = ?', nextPoll(cfg.worker.pollSeconds), b.id); continue; }
    const status = String(st.status).toLowerCase();
    if (st.scan_uuid && b.history_id && st.scan_uuid !== b.history_id) { // not documented today; used if Tenable adds it
      run("UPDATE batches SET status = 'failed', finished_at = ? WHERE id = ?", now(), b.id);
      failJobs(activeIds(), 'RUN_SUPERSEDED', 'The Tenable scan was started again by someone else, so this run cannot be tracked');
      continue;
    }
    if (ACTIVE_TEN.has(status) && !b.seen_active) run('UPDATE batches SET seen_active = 1 WHERE id = ?', b.id);
    const stale = !ACTIVE_TEN.has(status) && !b.seen_active && (Date.now() - Date.parse(b.started_at)) / 1000 < cfg.worker.staleStatusGraceSeconds;
    if (stale) { // may be the previous run's terminal status: keep polling until this run has been seen active
      run('UPDATE batches SET next_poll_at = ? WHERE id = ?', nextPoll(cfg.worker.pollSeconds), b.id);
    } else if (status === 'completed') {
      tx(() => {
        run("UPDATE batches SET status = 'processing', process_started_at = ?, next_poll_at = ? WHERE id = ?", now(), now(), b.id);
        for (const id of activeIds()) setStatus(id, 'Processing', { note: 'Scan finished; waiting for results' });
      });
    } else if (DEAD_SCAN_STATUSES.has(status)) {
      run("UPDATE batches SET status = 'failed', finished_at = ? WHERE id = ?", now(), b.id);
      failJobs(activeIds(), 'SCAN_FAILED', `Tenable reported the scan as "${status}"`);
    } else if (minutesAgo(b.started_at) > getSetting('scan_time_limit_minutes')) {
      run("UPDATE batches SET status = 'failed', finished_at = ? WHERE id = ?", now(), b.id);
      try { await tenable.stop(b.scan_id, `batch:${b.id}:timeout`); } catch (e) { console.error('[worker] stop after timeout failed:', e.message); }
      failJobs(activeIds(), 'SCAN_TIMEOUT', 'The scan exceeded the time limit'); // FR-15: never relaunched
    } else run('UPDATE batches SET next_poll_at = ? WHERE id = ?', nextPoll(cfg.worker.pollSeconds), b.id);
  }
}

// ---------------------------------------------------------------- results (FR-16/17, RES-03..08)
async function processBatches() {
  for (const b of all("SELECT * FROM batches WHERE status = 'processing' AND next_poll_at <= ?", now())) {
    const jobIds = JSON.parse(b.job_ids);
    const jobs = jobIds.map((id) => get('SELECT * FROM jobs WHERE id = ?', id)).filter((j) => j?.status === 'Processing');
    if (!jobs.length) { run("UPDATE batches SET status = 'done', finished_at = ? WHERE id = ?", now(), b.id); continue; }
    const profile = loadProfile(b.profile_id);
    const ten = cfg.tenable;
    const waited = minutesAgo(b.process_started_at);
    let records;
    try {
      const pluginIds = [...new Set([...profile.plugin_ids, ten.scanInfoPluginId, ...ten.authFailurePluginIds, ...(profile.evidence_plugin_id ? [profile.evidence_plugin_id] : [])])];
      const recs = await tenable.exportVulns({ pluginIds, states: ['OPEN', 'REOPENED', 'FIXED'], lastFound: unix(b.started_at) - 60, scanUuid: b.history_id || undefined, ips: JSON.parse(b.targets), ctx: `batch:${b.id}:results` }); // RES-05
      records = runRecords(recs, b); // RES-04: tied to this run, not just "newer than"
    } catch (e) {
      onTenableFailure(e, 'results export');
      if (waited > getSetting('processing_timeout_minutes')) {
        run("UPDATE batches SET status = 'failed', finished_at = ? WHERE id = ?", now(), b.id);
        failJobs(jobs.map((j) => j.id), 'PROCESSING_TIMEOUT', 'Results could not be retrieved in time');
      } else run('UPDATE batches SET next_poll_at = ? WHERE id = ?', nextPoll(cfg.worker.processPollSeconds), b.id);
      continue;
    }
    // RES-06: "completed" does not mean indexed. Wait (bounded) until this run's data shows up.
    if (!records.length && waited < getSetting('results_wait_minutes')) {
      run('UPDATE batches SET next_poll_at = ? WHERE id = ?', nextPoll(cfg.worker.processPollSeconds), b.id);
      continue;
    }
    finalizeBatch(b, jobs, profile, records);
  }
}

/** RES-04: keep only findings from this batch's run. Uses the launch's scan_uuid; for an adopted run (id unknown) falls back to schedule + start time. */
export function runRecords(recs, b) {
  if (b.history_id) return recs.filter((r) => r.scan?.uuid === b.history_id);
  const floor = Date.parse(b.launched_intent_at) - 60000;
  const mine = recs.filter((r) => r.scan?.schedule_uuid === b.schedule_uuid && Date.parse(r.scan?.started_at) >= floor);
  const latest = mine.reduce((m, r) => (Date.parse(r.scan.started_at) > m.t ? { t: Date.parse(r.scan.started_at), uuid: r.scan.uuid } : m), { t: 0, uuid: null }).uuid;
  return mine.filter((r) => r.scan.uuid === latest);
}

function finalizeBatch(b, jobs, profile, records) {
  const ten = cfg.tenable;
  const feed = feedVersion(records, ten.scanInfoPluginId) ?? capacityState.plugin_set; // the feed version is not a finding field; scanners expose loaded_plugin_set
  for (const job of jobs) {
    const rows = jobTargets(job.id).map((t) => {
      const c = classifyTarget({
        baselineFound: t.baseline_found === null ? null : !!t.baseline_found,
        baselineAssets: t.baseline_assets ? JSON.parse(t.baseline_assets) : [],
        records: records.filter((r) => r.asset?.ipv4 === t.ip), profile, ten,
      });
      return { ...t, ...c };
    });
    const missingBaseline = rows.some((t) => t.baseline_found === null);
    if (missingBaseline) { failJobs([job.id], 'BASELINE_MISSING', 'No pre-scan baseline was recorded for this job'); continue; }
    const counts = countResults(rows);
    const completedAt = now();
    const body = {
      classification: 'Confidential', // SEC-16
      job_id: job.id, profile: job.profile_name, reference: job.reference,
      requester: { cid: job.requester_cid, email: job.requester_email },
      scan: { tenable_scan_id: job.tenable_scan_id, tenable_history_id: job.tenable_history_id, plugin_feed_version: feed },
      timestamps_utc: { submitted: job.created_at, started: job.started_at, completed: completedAt }, // NFR-09
      counts,
      targets: rows.map((t) => ({ input: t.input, ip: t.ip, fqdn: t.fqdn, result: RESULTS[t.result], reason_code: t.reason_code, reason: t.reason_code ? REASON_TEXT[t.reason_code] : null })),
    };
    tx(() => {
      for (const t of rows) run('UPDATE job_targets SET result = ?, reason_code = ? WHERE id = ?', t.result, t.reason_code, t.id);
      const hash = storeReport(job.id, body);
      setStatus(job.id, 'Completed', { note: `Report generated (${hash.slice(0, 12)})` });
      if (job.is_test_run) run('UPDATE profiles SET test_run_passed = 1, test_run_job_id = ?, updated_at = ? WHERE id = ?', job.id, now(), job.profile_id);
    });
    inc('jobs_completed');
    mail.completed(get('SELECT * FROM jobs WHERE id = ?', job.id), counts); // FR-19: counts only, no hostnames or vulnerability detail
  }
  run("UPDATE batches SET status = 'done', finished_at = ? WHERE id = ?", now(), b.id);
}

// ---------------------------------------------------------------- stop / kill switch (SEC-14)
export async function stopBatch(batchId, actor, reason = 'Stopped by operator') {
  const b = get('SELECT * FROM batches WHERE id = ?', batchId);
  if (!b || !['running', 'processing', 'launching'].includes(b.status)) return [];
  const wasScanning = b.status === 'running';
  if (wasScanning) { try { await tenable.stop(b.scan_id, `batch:${b.id}:stop`); } catch (e) { onTenableFailure(e, 'scan stop'); throw e; } }
  run("UPDATE batches SET status = 'stopped', finished_at = ? WHERE id = ?", now(), b.id);
  const stopped = [];
  for (const id of JSON.parse(b.job_ids)) {
    const j = get('SELECT * FROM jobs WHERE id = ?', id);
    if (j && ['Running', 'Processing'].includes(j.status)) {
      const u = setStatus(id, 'Stopped', { note: reason, actor });
      mail.failed(u, reason); stopped.push(id);
    }
  }
  audit(actor, 'KILL_SWITCH_STOP', { tenableScanId: b.scan_id, detail: { batch: b.id, jobs: stopped, reason } });
  return stopped;
}

// ---------------------------------------------------------------- loop
let busy = false;
export async function tick() {
  if (busy) return; busy = true;
  const step = async (name, fn) => { try { await fn(); } catch (e) { console.error(`[worker] ${name}:`, e); } };
  try {
    await step('expire', expireStaleJobs);
    await step('notify', notifyWaiting);
    await step('profiles', expireProfiles);
    await step('reconcile', reconcileLaunching);
    await step('baseline', captureBaselines);
    await step('launch', launchJobs);
    await step('poll', pollRunning);
    await step('process', processBatches);
  } finally { busy = false; }
}

let timer;
export function startWorker() {
  if (!cfg.worker.enabled) return;
  timer = setInterval(tick, cfg.worker.tickMs); timer.unref?.();
  tick();
}
export const stopWorker = () => clearInterval(timer);
