// Job service: creation, lifecycle transitions (section 9), report storage.
import { all, get, run, tx } from './db.js';
import { audit } from './audit.js';
import { uuid, now, sha256, canonicalJson } from './util.js';
import { getSetting } from './settings.js';

export const STATUS = { SUBMITTED: 'Submitted', QUEUED: 'Queued', RUNNING: 'Running', PROCESSING: 'Processing', COMPLETED: 'Completed', FAILED: 'Failed', CANCELLED: 'Cancelled', STOPPED: 'Stopped', EXPIRED: 'Expired' };
export const TERMINAL = new Set(['Completed', 'Failed', 'Cancelled', 'Stopped', 'Expired']);
// Allowed transitions (section 9).
const NEXT = {
  Submitted: ['Queued'],
  Queued: ['Running', 'Cancelled', 'Expired', 'Failed'],
  Running: ['Processing', 'Failed', 'Stopped'],
  Processing: ['Completed', 'Failed', 'Stopped'],
};

export function setStatus(jobId, status, { note = null, actor = null, fields = {} } = {}) {
  const job = get('SELECT * FROM jobs WHERE id = ?', jobId);
  if (!job) throw new Error('no such job');
  if (job.status === status) return job;
  if (!(NEXT[job.status] || []).includes(status)) throw new Error(`Illegal job transition ${job.status} -> ${status}`);
  const sets = ['status = ?']; const vals = [status];
  for (const [k, v] of Object.entries(fields)) { sets.push(`${k} = ?`); vals.push(v); }
  if (TERMINAL.has(status)) { sets.push('finished_at = ?'); vals.push(now()); }
  run(`UPDATE jobs SET ${sets.join(', ')} WHERE id = ?`, ...vals, jobId);
  run('INSERT INTO job_events(job_id, ts, status, note) VALUES(?,?,?,?)', jobId, now(), status, note);
  audit(actor, 'JOB_STATUS', { jobId, tenableScanId: job.tenable_scan_id, detail: { from: job.status, to: status, note } }); // LOG-01
  return get('SELECT * FROM jobs WHERE id = ?', jobId);
}

export function createJob({ actor, profile, targets, reference, isTestRun = false }) {
  const id = uuid();
  tx(() => {
    run('INSERT INTO jobs(id, requester_cid, requester_email, profile_id, profile_name, reference, is_test_run, status, created_at) VALUES(?,?,?,?,?,?,?,?,?)',
      id, actor.cid, actor.email, profile.id, profile.name, reference || null, isTestRun ? 1 : 0, STATUS.SUBMITTED, now());
    run('INSERT INTO job_events(job_id, ts, status, note) VALUES(?,?,?,?)', id, now(), STATUS.SUBMITTED, 'Request passed validation');
    for (const t of targets) run('INSERT INTO job_targets(job_id, input, ip, fqdn) VALUES(?,?,?,?)', id, t.input, t.ip, t.fqdn);
    run("UPDATE jobs SET status = 'Queued' WHERE id = ?", id);
    run('INSERT INTO job_events(job_id, ts, status, note) VALUES(?,?,?,?)', id, now(), STATUS.QUEUED, 'Job ID issued');
  });
  audit(actor, 'JOB_SUBMITTED', { jobId: id, detail: { profile: profile.name, targets: targets.length, reference: reference || null, test_run: isTestRun } });
  return id;
}

export const queuePosition = (job) =>
  job.status === 'Queued' ? get("SELECT COUNT(*) c FROM jobs WHERE status = 'Queued' AND (created_at < ? OR (created_at = ? AND id < ?))", job.created_at, job.created_at, job.id).c + 1 : null;

export function jobView(job, { withTargets = true } = {}) {
  const v = { ...job, queue_position: queuePosition(job) };
  delete v.baseline_attempts;
  v.events = all('SELECT ts, status, note FROM job_events WHERE job_id = ? ORDER BY id', job.id);
  v.target_count = get('SELECT COUNT(*) c FROM job_targets WHERE job_id = ?', job.id).c;
  if (withTargets) v.targets = all('SELECT input, ip, fqdn, result, reason_code FROM job_targets WHERE job_id = ? ORDER BY id', job.id);
  v.has_report = !!get('SELECT 1 x FROM reports WHERE job_id = ?', job.id);
  return v;
}

export const userJobCounts = (cid) => ({
  queued: get("SELECT COUNT(*) c FROM jobs WHERE requester_cid = ? AND status = 'Queued'", cid).c,
  running: get("SELECT COUNT(*) c FROM jobs WHERE requester_cid = ? AND status IN ('Running','Processing')", cid).c,
});

export const limitsSnapshot = () => ({ per_user_queued: getSetting('per_user_queued'), per_user_running: getSetting('per_user_running') });

/** NFR-09: reports are immutable (DB triggers) and carry an integrity hash over their canonical JSON. */
export function storeReport(jobId, body) {
  const hash = sha256(canonicalJson(body));
  run('INSERT INTO reports(job_id, body, sha256, created_at) VALUES(?,?,?,?)', jobId, JSON.stringify(body), hash, now());
  return hash;
}
export function loadReport(jobId) {
  const r = get('SELECT * FROM reports WHERE job_id = ?', jobId);
  if (!r) return null;
  const body = JSON.parse(r.body);
  return { body, sha256: r.sha256, integrity_ok: sha256(canonicalJson(body)) === r.sha256 };
}
