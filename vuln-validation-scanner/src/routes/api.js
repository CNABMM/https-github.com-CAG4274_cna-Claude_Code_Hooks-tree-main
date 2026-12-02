// Portal API. Every route checks role and object access on the server (SEC-05).
import express from 'express';
import PDFDocument from 'pdfkit';
import { all, get, run } from '../db.js';
import { cfg } from '../config.js';
import { audit, queryAudit, checkRejectionSpike, checkVolume } from '../audit.js';
import { requirePerm } from '../auth.js';
import { can, ROLES } from '../rbac.js';
import { DEFS, allSettings, setSetting, getSetting, queuePaused } from '../settings.js';
import { validateTargets, parseCsvUpload, CSV_TEMPLATE, HARD_INPUT_CAP, usedToday } from '../validation.js';
import { createJob, jobView, loadReport, setStatus, userJobCounts, TERMINAL } from '../jobs.js';
import { loadProfile, pauseQueue, resumeQueue, stopBatch, capacityState, activeBlackouts } from '../worker.js';
import { parseCidr, UUID_RE, now, csvRow } from '../util.js';
import { secrets } from '../secrets.js';
import { tenable } from '../tenable/client.js';
import { mail } from '../notify.js';

const bad = (status, error, code = 'BAD_REQUEST') => Object.assign(new Error(error), { status, code });
const ip = (req) => req.ip;
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const isoDate = /^\d{4}-\d{2}-\d{2}$/;

// ------------------------------------------------------------------ profile helpers
const profileView = (p, full) => {
  const v = { id: p.id, name: p.name, description: p.description, credentialed: !!p.credentialed };
  if (!full) return v;
  return { ...v, scan_defs: JSON.parse(p.scan_defs), plugin_ids: JSON.parse(p.plugin_ids), scanner_group: p.scanner_group, owner: p.owner, evidence_plugin_id: p.evidence_plugin_id,
    safe_checks_attested: !!p.safe_checks_attested, attested_by: p.attested_by, attested_at: p.attested_at, next_review_date: p.next_review_date,
    status: p.status, test_run_passed: !!p.test_run_passed, test_run_job_id: p.test_run_job_id, updated_at: p.updated_at };
};

function cleanProfileInput(b) {
  const str = (v, n, max = 200) => { if (typeof v !== 'string' || v.trim().length < n || v.length > max) throw bad(400, 'Invalid profile field'); return v.trim(); };
  const out = {
    name: str(b.name, 3, 100), description: typeof b.description === 'string' ? b.description.slice(0, 500) : '',
    scanner_group: str(b.scanner_group, 1, 100), owner: str(b.owner, 2, 100),
    credentialed: b.credentialed ? 1 : 0,
  };
  if (!Array.isArray(b.scan_defs) || !b.scan_defs.length || b.scan_defs.length > 10) throw bad(400, 'At least one Tenable scan definition is required (max 10)');
  out.scan_defs = b.scan_defs.map((d) => {
    const scan_id = String(d.scan_id ?? '').trim(); const schedule_uuid = String(d.schedule_uuid ?? '').trim();
    if (!/^[\w.-]+$/.test(scan_id) || !/^[\w.-]+$/.test(schedule_uuid)) throw bad(400, 'Scan definitions need a scan ID and schedule UUID (letters, digits, - _ . only)');
    return { scan_id, schedule_uuid };
  });
  if (!Array.isArray(b.plugin_ids) || !b.plugin_ids.length || b.plugin_ids.length > 200 || !b.plugin_ids.every((x) => Number.isInteger(Number(x)) && Number(x) > 0)) throw bad(400, 'Plugin IDs must be a non-empty list of positive integers');
  out.plugin_ids = [...new Set(b.plugin_ids.map(Number))];
  out.evidence_plugin_id = b.evidence_plugin_id ? Number(b.evidence_plugin_id) : null;
  if (out.evidence_plugin_id !== null && !(Number.isInteger(out.evidence_plugin_id) && out.evidence_plugin_id > 0)) throw bad(400, 'Invalid evidence plugin ID');
  if (!isoDate.test(b.next_review_date || '')) throw bad(400, 'next_review_date must be YYYY-MM-DD');
  const days = (Date.parse(b.next_review_date) - Date.now()) / 864e5;
  if (!(days > 0)) throw bad(400, 'The next review date must be in the future');
  if (days > 184) throw bad(400, 'Profiles must be reviewed at least every 6 months (FR-21)');
  out.next_review_date = b.next_review_date;
  return out;
}

const CORE = ['scan_defs', 'plugin_ids', 'scanner_group', 'credentialed', 'evidence_plugin_id'];

// ------------------------------------------------------------------ access to a job / report
function accessJob(req, { report = false } = {}) {
  const id = req.params.id;
  const deny = (why) => {
    audit(req.user, 'ACCESS_DENIED', { outcome: 'denied', jobId: UUID_RE.test(id) ? id : null, ip: ip(req), detail: { why, path: req.originalUrl.split('?')[0] } }); // AC-05 / AC-11
    throw bad(403, 'Access denied', 'FORBIDDEN');
  };
  if (!UUID_RE.test(id)) deny('malformed id');
  const job = get('SELECT * FROM jobs WHERE id = ?', id);
  if (!job) deny('unknown id'); // same answer as "not yours": no enumeration (SEC-08)
  const own = job.requester_cid === req.user.cid;
  if (report ? !(own || can(req.user.roles, 'reports.view_all')) : !(own || can(req.user.roles, 'jobs.view_all'))) deny(report ? 'report not permitted' : 'job not permitted');
  return { job, own };
}

export function apiRouter() {
  const r = express.Router();

  // ---------------------------------------------------------------- identity
  r.get('/me', (req, res) => {
    const u = req.user;
    const perms = ['scan.submit', 'jobs.view_all', 'reports.view_all', 'job.stop', 'queue.control', 'profiles.manage', 'lists.manage', 'blackouts.manage', 'settings.manage', 'keys.rotate', 'audit.view'].filter((p) => can(u.roles, p));
    res.json({ cid: u.cid, email: u.email, roles: u.roles, mfaOk: u.mfaOk, perms, authMode: cfg.authMode, mock: cfg.tenable.mode === 'mock',
      limits: { ...userJobCounts(u.cid), per_user_queued: getSetting('per_user_queued'), per_user_running: getSetting('per_user_running'), max_targets: getSetting('max_targets_per_request'), daily_limit: getSetting('daily_target_limit'), used_today: usedToday(u.cid) } });
  });

  // ---------------------------------------------------------------- submission (FR-04..08, FR-24)
  r.get('/template.csv', (req, res) => { res.type('text/csv').attachment('vvs-targets-template.csv').send(CSV_TEMPLATE); });

  r.post('/csv/parse', requirePerm('scan.submit'), express.raw({ type: () => true, limit: '100kb' }), (req, res) => {
    try { res.json(parseCsvUpload(req.body, req.get('content-type'))); } catch (e) { throw bad(e.status || 400, e.message); }
  });

  const submissionInput = (req) => {
    const b = req.body || {};
    if (!Array.isArray(b.targets) || b.targets.some((t) => typeof t !== 'string')) throw bad(400, 'targets must be a list of strings');
    if (!b.targets.length) throw bad(400, 'Enter at least one target');
    if (b.targets.length > HARD_INPUT_CAP) throw bad(413, `Too many targets (max ${HARD_INPUT_CAP} per submission)`);
    let reference = null;
    if (b.reference !== undefined && b.reference !== null && b.reference !== '') {
      if (typeof b.reference !== 'string' || b.reference.length > 100 || !/^[\w .:#/-]+$/.test(b.reference)) throw bad(400, 'Reference may only contain letters, digits, spaces and . : # / - _ (max 100)');
      reference = b.reference.trim();
    }
    const picks = b.picks && typeof b.picks === 'object' ? b.picks : {};
    return { targets: b.targets, reference, picks };
  };
  const activeProfile = (id) => {
    const p = Number.isInteger(Number(id)) ? loadProfile(Number(id)) : null;
    if (!p || p.status !== 'active') throw bad(400, 'Choose an approved scan profile'); // FR-05
    return p;
  };
  const logRejections = (req, rejected) => {
    for (const x of rejected) audit(req.user, 'TARGET_REJECTED', { outcome: 'rejected', ip: ip(req), detail: { target: x.input, code: x.code } });
    if (rejected.length) checkRejectionSpike(req.user);
  };

  r.post('/validate', requirePerm('scan.submit'), wrap(async (req, res) => {
    const { targets, picks } = submissionInput(req);
    activeProfile(req.body.profile_id);
    const v = await validateTargets(targets, { cid: req.user.cid, picks });
    logRejections(req, v.rejected);
    res.json(v);
  }));

  r.post('/jobs', requirePerm('scan.submit'), wrap(async (req, res) => {
    const { targets, reference, picks } = submissionInput(req);
    const profile = activeProfile(req.body.profile_id);
    const counts = userJobCounts(req.user.cid);
    if (counts.queued >= getSetting('per_user_queued')) throw bad(429, `You already have ${counts.queued} queued jobs (limit ${getSetting('per_user_queued')}). Wait for one to start or cancel one.`, 'QUEUE_LIMIT'); // CAP-04
    const v = await validateTargets(targets, { cid: req.user.cid, picks });
    logRejections(req, v.rejected);
    if (v.needsPick.length) return res.status(409).json({ error: 'Some FQDNs resolve to several IP addresses - choose one for each', code: 'NEEDS_PICK', ...v });
    if (!v.valid.length) return res.status(422).json({ error: 'No valid targets to scan', code: 'NO_VALID_TARGETS', ...v });
    const id = createJob({ actor: req.user, profile, targets: v.valid, reference });
    checkVolume(req.user, usedToday(req.user.cid), getSetting('daily_target_limit'));
    const job = get('SELECT * FROM jobs WHERE id = ?', id);
    res.status(201).json({ job_id: id, status: job.status, queue_position: jobView(job, { withTargets: false }).queue_position, accepted: v.valid.length, rejected: v.rejected }); // FR-08
  }));

  // ---------------------------------------------------------------- profiles (FR-05, FR-21, SEC-13)
  r.get('/profiles', (req, res) => {
    const full = can(req.user.roles, 'profiles.manage') && req.query.all === '1';
    const rows = all(full ? 'SELECT * FROM profiles ORDER BY name' : "SELECT * FROM profiles WHERE status = 'active' ORDER BY name");
    res.json(rows.map((p) => profileView(p, full)));
  });

  r.post('/profiles', requirePerm('profiles.manage'), (req, res) => {
    const p = cleanProfileInput(req.body || {});
    if (get('SELECT 1 x FROM profiles WHERE name = ?', p.name)) throw bad(409, 'A profile with that name already exists');
    const att = req.body.safe_checks_attested === true;
    const t = now();
    const info = run('INSERT INTO profiles(name, description, scan_defs, plugin_ids, scanner_group, owner, credentialed, evidence_plugin_id, safe_checks_attested, attested_by, attested_at, next_review_date, status, created_by, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
      p.name, p.description, JSON.stringify(p.scan_defs), JSON.stringify(p.plugin_ids), p.scanner_group, p.owner, p.credentialed, p.evidence_plugin_id, att ? 1 : 0, att ? req.user.cid : null, att ? t : null, p.next_review_date, 'draft', req.user.cid, t, t);
    audit(req.user, 'PROFILE_CREATED', { ip: ip(req), detail: { id: Number(info.lastInsertRowid), name: p.name, attested: att } });
    res.status(201).json(profileView(get('SELECT * FROM profiles WHERE id = ?', info.lastInsertRowid), true));
  });

  const loadP = (req) => { const p = get('SELECT * FROM profiles WHERE id = ?', Number(req.params.id)); if (!p) throw bad(404, 'No such profile'); return p; };

  r.put('/profiles/:id', requirePerm('profiles.manage'), (req, res) => {
    const old = loadP(req); const n = cleanProfileInput(req.body || {});
    if (n.name !== old.name && get('SELECT 1 x FROM profiles WHERE name = ?', n.name)) throw bad(409, 'A profile with that name already exists');
    const oldV = profileView(old, true);
    const coreChanged = CORE.some((k) => JSON.stringify(k === 'credentialed' ? (oldV[k] ? 1 : 0) : oldV[k] ?? null) !== JSON.stringify(n[k] ?? null));
    const reviewChanged = n.next_review_date !== old.next_review_date;
    const reaffirm = req.body.safe_checks_attested === true;
    let att = old.safe_checks_attested; let attBy = old.attested_by; let attAt = old.attested_at;
    if (coreChanged || reviewChanged || reaffirm) { att = reaffirm ? 1 : 0; attBy = reaffirm ? req.user.cid : null; attAt = reaffirm ? now() : null; } // re-attest on every material change/review (SEC-13)
    const status = coreChanged && old.status === 'active' ? 'draft' : old.status; // must be re-tested before it is offered again
    run('UPDATE profiles SET name=?, description=?, scan_defs=?, plugin_ids=?, scanner_group=?, owner=?, credentialed=?, evidence_plugin_id=?, next_review_date=?, safe_checks_attested=?, attested_by=?, attested_at=?, test_run_passed=?, status=?, updated_at=? WHERE id=?',
      n.name, n.description, JSON.stringify(n.scan_defs), JSON.stringify(n.plugin_ids), n.scanner_group, n.owner, n.credentialed, n.evidence_plugin_id, n.next_review_date, att, attBy, attAt, coreChanged ? 0 : old.test_run_passed, status, now(), old.id);
    audit(req.user, 'PROFILE_UPDATED', { ip: ip(req), detail: { id: old.id, name: n.name, core_changed: coreChanged, status_after: status, before: { plugin_ids: oldV.plugin_ids, scan_defs: oldV.scan_defs, scanner_group: oldV.scanner_group }, after: { plugin_ids: n.plugin_ids, scan_defs: n.scan_defs, scanner_group: n.scanner_group } } });
    res.json(profileView(get('SELECT * FROM profiles WHERE id = ?', old.id), true));
  });

  r.post('/profiles/:id/test-run', requirePerm('profiles.manage'), wrap(async (req, res) => {
    const p = loadProfile(loadP(req).id);
    const { targets } = submissionInput(req);
    const v = await validateTargets(targets, { cid: req.user.cid, picks: req.body.picks || {} });
    logRejections(req, v.rejected);
    if (v.needsPick.length || !v.valid.length) return res.status(422).json({ error: 'Test run needs at least one valid lab target', ...v });
    const id = createJob({ actor: req.user, profile: p, targets: v.valid, reference: `Test run of ${p.name}`.slice(0, 100), isTestRun: true });
    res.status(201).json({ job_id: id, rejected: v.rejected });
  }));

  r.post('/profiles/:id/activate', requirePerm('profiles.manage'), (req, res) => {
    const p = loadP(req);
    const problems = [];
    if (!p.safe_checks_attested) problems.push('Safe-checks attestation is required (SEC-13)');
    if (!p.test_run_passed) problems.push('A successful test run is required (FR-21)');
    if (p.next_review_date <= now().slice(0, 10)) problems.push('The review date has passed');
    if (problems.length) throw bad(422, problems.join('; '), 'CANNOT_ACTIVATE');
    run("UPDATE profiles SET status = 'active', updated_at = ? WHERE id = ?", now(), p.id);
    audit(req.user, 'PROFILE_ACTIVATED', { ip: ip(req), detail: { id: p.id, name: p.name } });
    res.json(profileView(get('SELECT * FROM profiles WHERE id = ?', p.id), true));
  });

  r.post('/profiles/:id/retire', requirePerm('profiles.manage'), (req, res) => {
    const p = loadP(req);
    run("UPDATE profiles SET status = 'retired', updated_at = ? WHERE id = ?", now(), p.id);
    audit(req.user, 'PROFILE_RETIRED', { ip: ip(req), detail: { id: p.id, name: p.name } });
    res.json(profileView(get('SELECT * FROM profiles WHERE id = ?', p.id), true));
  });

  // ---------------------------------------------------------------- jobs & reports
  r.get('/jobs', (req, res) => {
    const all_ = req.query.scope === 'all';
    if (all_ && !can(req.user.roles, 'jobs.view_all')) { audit(req.user, 'ACCESS_DENIED', { outcome: 'denied', ip: ip(req), detail: { path: '/api/jobs?scope=all' } }); throw bad(403, 'Access denied', 'FORBIDDEN'); }
    const w = []; const p = [];
    if (!all_) { w.push('requester_cid = ?'); p.push(req.user.cid); }
    if (req.query.status) { w.push('status = ?'); p.push(String(req.query.status)); }
    const rows = all(`SELECT * FROM jobs ${w.length ? 'WHERE ' + w.join(' AND ') : ''} ORDER BY created_at DESC LIMIT 200`, ...p);
    res.json(rows.map((j) => ({ ...jobView(j, { withTargets: false }), requester_email: j.requester_email })));
  });

  r.get('/jobs/:id', (req, res) => {
    const { job } = accessJob(req);
    const v = jobView(job);
    const reportOk = job.requester_cid === req.user.cid || can(req.user.roles, 'reports.view_all');
    if (!reportOk) { v.targets = v.targets.map(({ input, ip: i }) => ({ input, ip: i })); v.has_report = false; }
    v.can_cancel = job.requester_cid === req.user.cid && job.status === 'Queued';
    v.can_stop = can(req.user.roles, 'job.stop') && ['Running', 'Processing'].includes(job.status);
    res.json(v);
  });

  r.post('/jobs/:id/cancel', (req, res) => {
    const { job } = accessJob(req);
    if (job.requester_cid !== req.user.cid) { audit(req.user, 'ACCESS_DENIED', { outcome: 'denied', jobId: job.id, ip: ip(req), detail: { why: 'cancel not owner' } }); throw bad(403, 'You can only cancel your own jobs', 'FORBIDDEN'); }
    if (job.status !== 'Queued') throw bad(409, 'Only queued jobs can be cancelled. A running job can only be stopped by the VM team.', 'NOT_QUEUED'); // FR-12
    setStatus(job.id, 'Cancelled', { note: 'Cancelled by requester', actor: req.user });
    res.json(jobView(get('SELECT * FROM jobs WHERE id = ?', job.id)));
  });

  r.post('/jobs/:id/stop', requirePerm('job.stop'), wrap(async (req, res) => {
    const { job } = accessJob(req);
    if (!['Running', 'Processing'].includes(job.status) || !job.batch_id) throw bad(409, 'Only running jobs can be stopped', 'NOT_RUNNING');
    const stopped = await stopBatch(job.batch_id, req.user, 'Stopped by VM/platform operator (kill switch)');
    res.json({ stopped_jobs: stopped });
  }));

  r.get('/jobs/:id/report', (req, res) => {
    const { job } = accessJob(req, { report: true });
    const rep = loadReport(job.id);
    if (!rep) throw bad(404, 'No report for this job');
    audit(req.user, 'REPORT_VIEWED', { jobId: job.id, tenableScanId: job.tenable_scan_id, ip: ip(req) });
    res.json({ ...rep.body, integrity: { sha256: rep.sha256, verified: rep.integrity_ok } });
  });

  r.get('/jobs/:id/report.csv', (req, res) => {
    const { job } = accessJob(req, { report: true });
    const rep = loadReport(job.id); if (!rep) throw bad(404, 'No report for this job');
    audit(req.user, 'REPORT_EXPORTED', { jobId: job.id, tenableScanId: job.tenable_scan_id, ip: ip(req), detail: { format: 'csv' } });
    let out = csvRow(['target', 'ip', 'fqdn', 'result', 'reason']);
    for (const t of rep.body.targets) out += csvRow([t.input, t.ip, t.fqdn, t.result, t.reason]); // formula-injection neutralised (SEC-09)
    res.type('text/csv').attachment(`report-${job.id}.csv`).send(out);
  });

  r.get('/jobs/:id/report.pdf', (req, res) => { // FR-25
    const { job } = accessJob(req, { report: true });
    const rep = loadReport(job.id); if (!rep) throw bad(404, 'No report for this job');
    audit(req.user, 'REPORT_EXPORTED', { jobId: job.id, tenableScanId: job.tenable_scan_id, ip: ip(req), detail: { format: 'pdf' } });
    const b = rep.body;
    res.type('application/pdf').attachment(`report-${job.id}.pdf`);
    const doc = new PDFDocument({ margin: 48, info: { Title: `Validation report ${job.id}` } });
    doc.pipe(res);
    doc.fontSize(9).fillColor('#b00020').text('CONFIDENTIAL', { align: 'right' });
    doc.fillColor('#000').fontSize(18).text('Vulnerability Validation Report');
    doc.moveDown(.5).fontSize(10);
    const kv = [['Job ID', b.job_id], ['Profile', b.profile], ['Reference', b.reference || '-'], ['Requester', b.requester.email],
      ['Tenable scan ID', b.scan.tenable_scan_id], ['Tenable history ID', b.scan.tenable_history_id], ['Plugin feed version', b.scan.plugin_feed_version || 'n/a'],
      ['Submitted (UTC)', b.timestamps_utc.submitted], ['Started (UTC)', b.timestamps_utc.started], ['Completed (UTC)', b.timestamps_utc.completed],
      ['Integrity hash (SHA-256)', rep.sha256]];
    for (const [k, v] of kv) doc.font('Helvetica-Bold').text(`${k}: `, { continued: true }).font('Helvetica').text(String(v));
    doc.moveDown().font('Helvetica-Bold').text(`Fixed ${b.counts.fixed}   Still open ${b.counts.still_open}   Not affected ${b.counts.not_affected}   Not assessed ${b.counts.not_assessed}`);
    doc.moveDown().font('Helvetica-Bold').text('Target', 48, doc.y, { continued: true, width: 230 }).text('Result', 290, undefined, { continued: true }).text('Reason', 400);
    doc.font('Helvetica');
    for (const t of b.targets) { const y = doc.y; doc.text(`${t.input}${t.fqdn ? ` (${t.ip})` : ''}`, 48, y, { width: 235 }); doc.text(t.result, 290, y, { width: 100 }); doc.text(t.reason || '', 400, y, { width: 150 }); doc.moveDown(0.2); if (doc.y > 720) doc.addPage(); }
    doc.end();
  });

  // ---------------------------------------------------------------- queue (SEC-14)
  r.get('/queue', (req, res) => {
    res.json({
      paused: queuePaused(), depth: get("SELECT COUNT(*) c FROM jobs WHERE status = 'Queued'").c,
      active: get("SELECT COUNT(*) c FROM jobs WHERE status IN ('Running','Processing')").c,
      capacity: capacityState, blackouts_active: activeBlackouts().length,
    });
  });
  r.post('/queue/pause', requirePerm('queue.control'), (req, res) => { pauseQueue(`Paused by ${req.user.cid}`, req.user); res.json({ paused: true }); });
  r.post('/queue/resume', requirePerm('queue.control'), (req, res) => { resumeQueue(req.user); res.json({ paused: false }); });
  r.post('/queue/killswitch', requirePerm('queue.control'), wrap(async (req, res) => {
    pauseQueue('Kill switch activated', req.user);
    const stopped = []; const errors = [];
    for (const b of all("SELECT id FROM batches WHERE status IN ('running','processing','launching')")) {
      try { stopped.push(...await stopBatch(b.id, req.user, 'Kill switch activated')); } catch (e) { errors.push(e.message); }
    }
    audit(req.user, 'KILL_SWITCH', { ip: ip(req), detail: { stopped, errors } });
    res.json({ paused: true, stopped_jobs: stopped, errors });
  }));

  // ---------------------------------------------------------------- deny list / permitted ranges / blackouts (FR-23, FR-26, SEC-15, SEC-19)
  for (const [path, table, label] of [['deny-list', 'deny_list', 'DENYLIST'], ['permitted-ranges', 'permitted_ranges', 'PERMITTED_RANGE']]) {
    r.get(`/${path}`, requirePerm('audit.view'), (req, res) => res.json(all(`SELECT * FROM ${table} ORDER BY id`)));
    r.post(`/${path}`, requirePerm('lists.manage'), (req, res) => {
      const c = parseCidr(req.body?.cidr ?? '');
      if (!c) throw bad(400, 'Enter an IPv4 address or CIDR block, e.g. 10.20.0.0/16');
      const note = String(req.body?.note || '').slice(0, 200);
      if (get(`SELECT 1 x FROM ${table} WHERE cidr = ?`, c.text)) throw bad(409, 'Already present');
      const info = run(`INSERT INTO ${table}(cidr, note, created_by, created_at) VALUES(?,?,?,?)`, c.text, note, req.user.cid, now());
      audit(req.user, `${label}_ADDED`, { ip: ip(req), detail: { cidr: c.text, note } });
      res.status(201).json(get(`SELECT * FROM ${table} WHERE id = ?`, info.lastInsertRowid));
    });
    r.delete(`/${path}/:id`, requirePerm('lists.manage'), (req, res) => {
      const row = get(`SELECT * FROM ${table} WHERE id = ?`, Number(req.params.id)); if (!row) throw bad(404, 'Not found');
      run(`DELETE FROM ${table} WHERE id = ?`, row.id);
      audit(req.user, `${label}_REMOVED`, { ip: ip(req), detail: { cidr: row.cidr } });
      res.json({ ok: true });
    });
  }

  r.get('/blackouts', requirePerm('audit.view'), (req, res) => res.json(all('SELECT * FROM blackouts ORDER BY ends_at DESC LIMIT 200')));
  r.post('/blackouts', requirePerm('blackouts.manage'), (req, res) => {
    const b = req.body || {};
    const scope = b.scope === 'range' ? 'range' : 'global';
    let cidr = null;
    if (scope === 'range') { const c = parseCidr(b.cidr ?? ''); if (!c) throw bad(400, 'A range blackout needs a valid IPv4 address or CIDR'); cidr = c.text; }
    const s = Date.parse(b.starts_at); const e = Date.parse(b.ends_at);
    if (!Number.isFinite(s) || !Number.isFinite(e) || e <= s) throw bad(400, 'Provide a start and an end time (end after start)');
    const info = run('INSERT INTO blackouts(scope, cidr, starts_at, ends_at, note, created_by, created_at) VALUES(?,?,?,?,?,?,?)', scope, cidr, new Date(s).toISOString(), new Date(e).toISOString(), String(b.note || '').slice(0, 200), req.user.cid, now());
    audit(req.user, 'BLACKOUT_ADDED', { ip: ip(req), detail: { scope, cidr, starts_at: new Date(s).toISOString(), ends_at: new Date(e).toISOString() } });
    res.status(201).json(get('SELECT * FROM blackouts WHERE id = ?', info.lastInsertRowid));
  });
  r.delete('/blackouts/:id', requirePerm('blackouts.manage'), (req, res) => {
    const row = get('SELECT * FROM blackouts WHERE id = ?', Number(req.params.id)); if (!row) throw bad(404, 'Not found');
    run('DELETE FROM blackouts WHERE id = ?', row.id);
    audit(req.user, 'BLACKOUT_REMOVED', { ip: ip(req), detail: { scope: row.scope, cidr: row.cidr } });
    res.json({ ok: true });
  });

  // ---------------------------------------------------------------- settings (FR-22)
  r.get('/settings', requirePerm('audit.view'), (req, res) => res.json({ values: allSettings(), bounds: Object.fromEntries(Object.entries(DEFS).filter(([, d]) => !d.hidden).map(([k, d]) => [k, { min: d.min, max: d.max, help: d.help }])) }));
  r.put('/settings', requirePerm('settings.manage'), (req, res) => {
    const entries = Object.entries(req.body || {});
    for (const [k, v] of entries) { if (!DEFS[k] || DEFS[k].hidden) throw bad(400, `Unknown setting ${k}`); const err = (() => { const d = DEFS[k]; const n = Number(v); return !Number.isInteger(n) || n < d.min || n > d.max ? `${k} must be a whole number between ${d.min} and ${d.max}` : null; })(); if (err) throw bad(400, err); }
    for (const [k, v] of entries) if (getSetting(k) !== Number(v)) setSetting(k, v, req.user, { ip: ip(req) });
    res.json({ values: allSettings() });
  });

  // ---------------------------------------------------------------- key rotation (SEC-12): pause -> rotate -> verify -> resume
  r.post('/admin/rotate-keys', requirePerm('keys.rotate'), wrap(async (req, res) => {
    const wasPaused = queuePaused();
    audit(req.user, 'KEY_ROTATION_STARTED', { ip: ip(req) });
    if (!wasPaused) pauseQueue('API key rotation', req.user);
    try {
      await secrets().rotateTenableKeys();
      await tenable.scanners('system:key-rotation-verify'); // verify the new keys work before resuming
    } catch (e) {
      audit(req.user, 'KEY_ROTATION_FAILED', { outcome: 'error', ip: ip(req), detail: { error: String(e.message).slice(0, 200) } });
      mail.adminAlert('Key rotation failed', 'The queue remains paused. Investigate before resuming.');
      throw bad(500, 'Rotation or verification failed; the queue stays paused.', 'ROTATION_FAILED');
    }
    if (!wasPaused) resumeQueue(req.user);
    audit(req.user, 'KEY_ROTATION_COMPLETED', { ip: ip(req) });
    res.json({ ok: true });
  }));

  // ---------------------------------------------------------------- audit viewer (FR-27, OI-09 default: in-app)
  r.get('/audit', requirePerm('audit.view'), (req, res) => res.json(queryAudit({ limit: req.query.limit, before: req.query.before, cid: req.query.cid, action: req.query.action, jobId: req.query.job_id })));

  r.use((req, res) => res.status(404).json({ error: 'Not found' }));
  return r;
}
void ROLES; void TERMINAL;
