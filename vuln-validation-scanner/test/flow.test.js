import { BASE } from './env.js';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

let server; let db; let workerMod;

before(async () => {
  const { cfg } = await import('../src/config.js');
  const { allowHost } = await import('../src/egress.js');
  const { createApp } = await import('../src/app.js');
  const { seedDev } = await import('../src/seed.js');
  workerMod = await import('../src/worker.js');
  db = await import('../src/db.js');
  allowHost(cfg.baseUrl);
  seedDev();
  // Tests poll every 250 ms (~240 req/min per user); the default per-user API limit is 120/min, which made runs timing-dependent.
  db.run("INSERT INTO settings(key, value) VALUES('api_rate_limit_per_minute', '1000')");
  server =http.createServer(createApp());
  await new Promise((r) => server.listen(cfg.port, r));
  workerMod.startWorker();
});
after(() => { workerMod.stopWorker(); server.close(); setTimeout(() => process.exit(0), 100).unref(); });

// ---- helpers
const users = { alice: 'C100001', bob: 'C100002', carol: 'C100003', dave: 'C100004', erin: 'C100005', mallory: 'C100009' };
const sessions = {};
async function login(name) {
  if (sessions[name]) return sessions[name];
  const res = await fetch(`${BASE}/auth/dev`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `cid=${users[name]}` });
  const c = res.headers.get('set-cookie');
  if (res.status === 302 && c) sessions[name] = c.split(';')[0];
  return { status: res.status, cookie: sessions[name] };
}
async function api(name, method, path, body, extra = {}) {
  if (!sessions[name]) await login(name);
  const res = await fetch(`${BASE}/api${path}`, { method, headers: { cookie: sessions[name], 'x-requested-with': 'vvs', ...(body ? { 'content-type': 'application/json' } : {}), ...extra.headers }, body: extra.raw ?? (body ? JSON.stringify(body) : undefined) });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('json') ? await res.json() : ct.includes('pdf') ? Buffer.from(await res.arrayBuffer()) : await res.text();
  return { status: res.status, data };
}
const mock = (path, body) => fetch(`${BASE}/mock-tenable/_admin/${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body || {}) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(name, jobId, statuses, timeout = 30000) {
  const t0 = Date.now();
  for (;;) {
    const { data } = await api(name, 'GET', `/jobs/${jobId}`);
    if (statuses.includes(data.status)) return data;
    if (Date.now() - t0 > timeout) throw new Error(`timeout waiting for ${statuses} (last ${data.status})`);
    await sleep(250);
  }
}
const profileId = async (name) => (await api('alice', 'GET', '/profiles')).data.find((p) => p.name.startsWith(name)).id;
const audit = (action) => db.all('SELECT * FROM audit WHERE action = ?', action);

// ---- AC-07 / AC-06 / FR-01..03
test('AC-07: no session -> redirected to sign-in; API says 401', async () => {
  const r = await fetch(`${BASE}/`, { redirect: 'manual' });
  assert.equal(r.status, 302); assert.equal(r.headers.get('location'), '/auth/login');
  assert.equal((await fetch(`${BASE}/api/me`)).status, 401);
});

test('AC-06: user outside approved Okta groups is denied (and logged)', async () => {
  const r = await login('mallory');
  assert.equal(r.status, 403);
  assert.ok(audit('LOGIN_DENIED').length >= 1);
});

test('FR-02: identity comes from the token; roles map from groups', async () => {
  const me = (await api('alice', 'GET', '/me')).data;
  assert.equal(me.cid, 'C100001'); assert.deepEqual(me.roles, ['requester']);
  assert.ok(!me.perms.includes('profiles.manage'));
});

// ---- role enforcement (SEC-05)
test('SEC-05: server-side role checks; admin cannot edit profiles / deny list', async () => {
  assert.equal((await api('alice', 'POST', '/deny-list', { cidr: '10.1.1.1' })).status, 403);
  assert.equal((await api('carol', 'POST', '/deny-list', { cidr: '10.1.1.1' })).status, 403);
  assert.equal((await api('carol', 'POST', '/profiles', {})).status, 403);
  assert.equal((await api('alice', 'PUT', '/settings', { queue_threshold: 5 })).status, 403);
  assert.equal((await api('bob', 'PUT', '/settings', { queue_threshold: 5 })).status, 403);
  assert.equal((await api('dave', 'POST', '/jobs', {})).status, 403); // auditor is read-only
});

test('CSRF: state-changing request without the custom header is rejected', async () => {
  await login('alice');
  const r = await fetch(`${BASE}/api/jobs`, { method: 'POST', headers: { cookie: sessions.alice, 'content-type': 'application/json' }, body: '{}' });
  assert.equal(r.status, 403);
});

// ---- FR-22 bounds
test('FR-22: settings bounds are enforced (threshold <= 24, scan time <= 8h)', async () => {
  assert.equal((await api('carol', 'PUT', '/settings', { queue_threshold: 25 })).status, 400);
  assert.equal((await api('carol', 'PUT', '/settings', { scan_time_limit_minutes: 481 })).status, 400);
  assert.equal((await api('carol', 'PUT', '/settings', { queue_threshold: 24 })).status, 200);
  assert.equal((await api('carol', 'PUT', '/settings', { queue_threshold: 20 })).status, 200);
  assert.ok(audit('SETTING_CHANGED').length >= 2); // FR-23
});

// ---- AC-08
test('AC-08: deny-listed, out-of-range, CIDR, duplicate, bad format and over-limit targets get reason codes', async () => {
  await api('carol', 'PUT', '/settings', { max_targets_per_request: 3 });
  const pid = await profileId('Java4Shell');
  const { status, data } = await api('alice', 'POST', '/validate', { profile_id: pid, targets: ['10.20.99.5', '8.8.8.8', '10.20.1.0/24', '10.20.1.1', '10.20.1.1', 'not a host', '10.20.2.1', '10.20.2.3', '10.20.2.5', '10.20.2.1-10.20.2.9', '::1'] });
  assert.equal(status, 200);
  const code = (i) => data.rejected.find((r) => r.input === i)?.code;
  assert.equal(code('10.20.99.5'), 'DENY_LISTED');
  assert.equal(code('8.8.8.8'), 'OUT_OF_RANGE');
  assert.equal(code('10.20.1.0/24'), 'RANGE_NOT_ALLOWED');
  assert.equal(code('10.20.2.1-10.20.2.9'), 'RANGE_NOT_ALLOWED');
  assert.equal(code('not a host'), 'INVALID_FORMAT');
  assert.equal(code('::1'), 'IPV6_UNSUPPORTED');
  assert.equal(data.rejected.filter((r) => r.code === 'DUPLICATE').length, 1);
  assert.equal(data.valid.length, 3);
  assert.equal(data.rejected.filter((r) => r.code === 'OVER_REQUEST_LIMIT').length, 1);
  await api('carol', 'PUT', '/settings', { max_targets_per_request: 50 });
  assert.ok(audit('TARGET_REJECTED').length >= 6); // LOG-01
});

test('SEC-19: nobody (not even an approver) can override the deny list when submitting', async () => {
  const pid = await profileId('Java4Shell');
  const r = await api('bob', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.99.7'], override: true });
  assert.equal(r.status, 422); assert.equal(r.data.rejected[0].code, 'DENY_LISTED');
});

test('FR-05: only active profiles can be used; unknown profile rejected', async () => {
  assert.equal((await api('alice', 'POST', '/jobs', { profile_id: 9999, targets: ['10.20.1.10'] })).status, 400);
  const list = (await api('alice', 'GET', '/profiles')).data;
  assert.ok(list.length >= 1 && list.every((p) => !('plugin_ids' in p)), 'requesters must not see profile internals');
});

// ---- SEC-09 CSV
test('SEC-09: CSV upload checks size, MIME type, encoding; header row required', async () => {
  const post = (body, type) => api('alice', 'POST', '/csv/parse', null, { raw: body, headers: { 'content-type': type } });
  assert.equal((await post('target\r\n10.20.1.1\r\n10.20.1.2', 'text/csv')).data.targets.length, 2);
  assert.equal((await post('x'.repeat(101 * 1024), 'text/csv')).status, 413);
  assert.equal((await post('target\n1.1.1.1', 'image/png')).status, 415);
  assert.equal((await post('10.20.1.1\n10.20.1.2', 'text/csv')).status, 400); // no header
  assert.equal((await post(Buffer.from([0x74, 0x61, 0x72, 0x67, 0x65, 0x74, 0x0a, 0xff, 0xfe]), 'text/csv')).status, 400); // not UTF-8
});

// ---- AC-01, AC-04, AC-09, FR-17/18, RES-*
test('AC-01/04: Fixed, Still open, Not affected and Not assessed (unreachable / ambiguous) in one report; email has no host detail', async () => {
  const pid = await profileId('Java4Shell');
  const sub = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.1.10', '10.20.1.12', '10.20.1.13', '10.20.1.17', '10.20.1.19'], reference: 'INC-1234' });
  assert.equal(sub.status, 201);
  assert.match(sub.data.job_id, /^[0-9a-f-]{36}$/); assert.ok(sub.data.queue_position >= 1); // FR-08, SEC-08
  const job = await waitFor('alice', sub.data.job_id, ['Completed', 'Failed']);
  assert.equal(job.status, 'Completed', job.failure_detail);
  const rep = (await api('alice', 'GET', `/jobs/${job.id}/report`)).data;
  const res = Object.fromEntries(rep.targets.map((t) => [t.ip, t]));
  assert.equal(res['10.20.1.10'].result, 'Still open');
  assert.equal(res['10.20.1.12'].result, 'Fixed');
  assert.equal(res['10.20.1.13'].result, 'Not affected');
  assert.equal(res['10.20.1.17'].result, 'Not assessed'); assert.equal(res['10.20.1.17'].reason_code, 'unreachable'); // AC-04
  assert.equal(res['10.20.1.19'].result, 'Not assessed'); assert.equal(res['10.20.1.19'].reason_code, 'asset_not_matched'); // RES-08
  assert.equal(rep.reference, 'INC-1234');
  assert.equal(rep.scan.tenable_history_id, job.tenable_history_id);
  assert.equal(rep.integrity.verified, true);
  assert.equal(rep.counts.fixed + rep.counts.still_open + rep.counts.not_affected + rep.counts.not_assessed, 5); // exactly one result each
  const mail = db.get("SELECT * FROM outbox WHERE subject LIKE ? AND subject LIKE '%completed%'", `%${job.id.slice(0, 8)}%`);
  assert.ok(mail, 'completion email sent');
  assert.ok(mail.body.includes(job.id) && mail.body.includes('Fixed: 1') && mail.body.includes('Still open: 1'));
  assert.ok(!/10\.20\.1\./.test(mail.body) && !/Plugin|CVE/i.test(mail.body), 'no host or vulnerability detail in email (FR-19)');
  // PDF + CSV exports (FR-25, SEC-09)
  const pdf = await api('alice', 'GET', `/jobs/${job.id}/report.pdf`);
  assert.equal(pdf.data.subarray(0, 4).toString(), '%PDF');
  const csv = await api('alice', 'GET', `/jobs/${job.id}/report.csv`);
  assert.match(csv.data, /Still open/);
});

test('AC-09: credentialed scan that fails to authenticate is Not assessed (authentication failed), never Fixed', async () => {
  const pid = await profileId('Credentialed');
  const sub = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.1.18', '10.20.1.12'] });
  const job = await waitFor('alice', sub.data.job_id, ['Completed', 'Failed']);
  assert.equal(job.status, 'Completed');
  const rep = (await api('alice', 'GET', `/jobs/${job.id}/report`)).data;
  const t = Object.fromEntries(rep.targets.map((x) => [x.ip, x]));
  assert.equal(t['10.20.1.18'].result, 'Not assessed'); assert.equal(t['10.20.1.18'].reason_code, 'authentication_failed');
  assert.equal(t['10.20.1.12'].result, 'Fixed');
});

// ---- AC-05, AC-11, SEC-08
test('AC-05/AC-11: other users cannot open a job or report; guessing ids is denied and logged', async () => {
  const pid = await profileId('Java4Shell');
  const sub = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.3.13'] });
  const id = sub.data.job_id;
  const before = audit('ACCESS_DENIED').length;
  assert.equal((await api('erin', 'GET', `/jobs/${id}`)).status, 403);
  assert.equal((await api('erin', 'GET', `/jobs/${id}/report`)).status, 403);
  assert.equal((await api('erin', 'POST', `/jobs/${id}/cancel`)).status, 403);
  assert.equal((await api('erin', 'GET', '/jobs/00000000-0000-4000-8000-000000000000')).status, 403);
  assert.equal((await api('erin', 'GET', '/jobs/1')).status, 403);
  assert.ok(audit('ACCESS_DENIED').length >= before + 5);
  assert.equal((await api('erin', 'GET', '/jobs?scope=all')).status, 403);
  await waitFor('alice', id, ['Completed']);
  // allowed: approver and auditor read; admin gets metadata but not report (FR-20)
  assert.equal((await api('bob', 'GET', `/jobs/${id}/report`)).status, 200);
  assert.equal((await api('dave', 'GET', `/jobs/${id}/report`)).status, 200);
  assert.equal((await api('carol', 'GET', `/jobs/${id}/report`)).status, 403);
  assert.equal((await api('carol', 'GET', `/jobs/${id}`)).status, 200);
  assert.ok(audit('REPORT_VIEWED').length >= 2);
});

// ---- FR-12
test('FR-12: requester can cancel a queued job but not a running one', async () => {
  await api('carol', 'POST', '/queue/pause');
  const pid = await profileId('Java4Shell');
  const q = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.4.11'] });
  assert.equal((await api('alice', 'POST', `/jobs/${q.data.job_id}/cancel`)).data.status, 'Cancelled');
  await api('carol', 'POST', '/queue/resume');
  const r = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.4.13'] });
  await waitFor('alice', r.data.job_id, ['Running', 'Processing', 'Completed']);
  const c = await api('alice', 'POST', `/jobs/${r.data.job_id}/cancel`);
  assert.equal(c.status, 409);
  await waitFor('alice', r.data.job_id, ['Completed']);
});

// ---- CAP-04
test('CAP-04: per-user queued-job limit', async () => {
  await api('carol', 'POST', '/queue/pause');
  await api('carol', 'PUT', '/settings', { per_user_queued: 2 });
  const pid = await profileId('Java4Shell');
  const ids = [];
  for (let i = 0; i < 2; i++) ids.push((await api('erin', 'POST', '/jobs', { profile_id: pid, targets: [`10.20.5.${11 + i * 2}`] })).data.job_id);
  const third = await api('erin', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.5.21'] });
  assert.equal(third.status, 429); assert.equal(third.data.code, 'QUEUE_LIMIT');
  for (const id of ids) await api('erin', 'POST', `/jobs/${id}/cancel`);
  await api('carol', 'PUT', '/settings', { per_user_queued: 5 });
  await api('carol', 'POST', '/queue/resume');
});

// ---- AC-03 / CAP-01 / CAP-02
test('AC-03: two users submit the same profile at once - both complete with separate reports', async () => {
  await api('carol', 'POST', '/queue/pause');
  const pid = await profileId('Java4Shell');
  const a = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.6.10', '10.20.6.12'] });
  const e = await api('erin', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.6.13', '10.20.6.12'] });
  await api('carol', 'POST', '/queue/resume');
  const ja = await waitFor('alice', a.data.job_id, ['Completed', 'Failed']);
  const je = await waitFor('erin', e.data.job_id, ['Completed', 'Failed']);
  assert.equal(ja.status, 'Completed'); assert.equal(je.status, 'Completed');
  assert.equal(ja.batch_id, je.batch_id, 'batched into one launch (CAP-02)');
  const ra = (await api('alice', 'GET', `/jobs/${ja.id}/report`)).data; const re = (await api('erin', 'GET', `/jobs/${je.id}/report`)).data;
  assert.equal(ra.targets.length, 2); assert.equal(re.targets.length, 2);
  assert.ok(!JSON.stringify(ra).includes('10.20.6.13'), "alice's report must not include erin's targets");
  assert.notEqual(ra.job_id, re.job_id);
});

// ---- AC-02
test('AC-02: with 22 scans already running the job stays queued, then starts automatically', async () => {
  await mock('background', { count: 22 });
  const pid = await profileId('Java4Shell');
  const s = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.7.13'] });
  await sleep(2500);
  assert.equal((await api('alice', 'GET', `/jobs/${s.data.job_id}`)).data.status, 'Queued');
  const q = (await api('alice', 'GET', '/queue')).data;
  assert.equal(q.capacity.running, 22);
  await mock('background', { count: 0 });
  const done = await waitFor('alice', s.data.job_id, ['Completed', 'Failed']);
  assert.equal(done.status, 'Completed');
});

test('FR-10: job does not start when no scanner in the group is online', async () => {
  await mock('scanner', { name: 'lab-scanner-1', offline: true }); await mock('scanner', { name: 'lab-scanner-2', offline: true });
  const pid = await profileId('Java4Shell');
  const s = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.7.23'] });
  await sleep(2000);
  assert.equal((await api('alice', 'GET', `/jobs/${s.data.job_id}`)).data.status, 'Queued');
  await mock('scanner', { name: 'lab-scanner-1', offline: false });
  assert.equal((await waitFor('alice', s.data.job_id, ['Completed', 'Failed'])).status, 'Completed');
});

// ---- SEC-15
test('SEC-15: a global blackout window holds jobs in the queue', async () => {
  const start = new Date(Date.now() - 60000).toISOString(); const end = new Date(Date.now() + 3600000).toISOString();
  const b = (await api('bob', 'POST', '/blackouts', { scope: 'global', starts_at: start, ends_at: end })).data;
  const pid = await profileId('Java4Shell');
  const s = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.8.13'] });
  await sleep(2000);
  assert.equal((await api('alice', 'GET', `/jobs/${s.data.job_id}`)).data.status, 'Queued');
  await api('bob', 'DELETE', `/blackouts/${b.id}`);
  assert.equal((await waitFor('alice', s.data.job_id, ['Completed', 'Failed'])).status, 'Completed');
});

// ---- AC-10 / TEN-07
test('AC-10: repeated HTTP 429 -> backoff, queue paused, admin alerted; no scan launched', async () => {
  const pid = await profileId('Java4Shell');
  await mock('fail', { status: 429, count: 500, retryAfter: 0 });
  const s = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.9.13'] });
  const t0 = Date.now();
  while (Date.now() - t0 < 15000 && !(await api('alice', 'GET', '/queue')).data.paused) await sleep(250);
  assert.equal((await api('alice', 'GET', '/queue')).data.paused, true);
  assert.ok(audit('ALERT_QUEUE_PAUSED').length >= 1); // LOG-02
  await mock('reset');
  assert.equal((await api('alice', 'GET', `/jobs/${s.data.job_id}`)).data.status, 'Queued');
  await api('carol', 'POST', '/queue/resume');
  assert.equal((await waitFor('alice', s.data.job_id, ['Completed', 'Failed'])).status, 'Completed');
});

// ---- SEC-14
test('SEC-14: kill switch pauses the queue and stops a running scan', async () => {
  const pid = await profileId('Java4Shell');
  const s = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.10.13'] });
  await waitFor('alice', s.data.job_id, ['Running']);
  assert.equal((await api('alice', 'POST', '/queue/killswitch')).status, 403); // requester cannot
  const k = await api('bob', 'POST', '/queue/killswitch');
  assert.equal(k.status, 200); assert.ok(k.data.stopped_jobs.includes(s.data.job_id));
  assert.equal((await api('alice', 'GET', `/jobs/${s.data.job_id}`)).data.status, 'Stopped');
  assert.equal((await api('alice', 'GET', '/queue')).data.paused, true);
  await api('carol', 'POST', '/queue/resume');
});

// ---- FR-21
test('FR-21: new profile needs attestation + a passing test run before activation; core edits reset it', async () => {
  const review = new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10);
  const body = { name: 'Test Profile X', scan_defs: [{ scan_id: '101', schedule_uuid: 'mock-sched-101' }], plugin_ids: [100001], scanner_group: 'lab-group', owner: 'VM', next_review_date: review, credentialed: false };
  const p = (await api('bob', 'POST', '/profiles', body)).data;
  assert.equal(p.status, 'draft');
  assert.equal((await api('bob', 'POST', `/profiles/${p.id}/activate`)).status, 422);
  assert.ok(!(await api('alice', 'GET', '/profiles')).data.some((x) => x.id === p.id));
  assert.equal((await api('bob', 'PUT', `/profiles/${p.id}`, { ...body, safe_checks_attested: true })).data.safe_checks_attested, true);
  assert.equal((await api('bob', 'POST', `/profiles/${p.id}/activate`)).status, 422); // still no test run
  const tr = await api('bob', 'POST', `/profiles/${p.id}/test-run`, { targets: ['10.20.11.13'] });
  assert.equal(tr.status, 201);
  assert.equal((await waitFor('bob', tr.data.job_id, ['Completed', 'Failed'])).status, 'Completed');
  assert.equal((await api('bob', 'POST', `/profiles/${p.id}/activate`)).data.status, 'active');
  const edited = (await api('bob', 'PUT', `/profiles/${p.id}`, { ...body, plugin_ids: [100001, 100002] })).data;
  assert.equal(edited.status, 'draft'); assert.equal(edited.test_run_passed, false); assert.equal(edited.safe_checks_attested, false);
  assert.equal((await api('bob', 'PUT', `/profiles/${p.id}`, { ...body, next_review_date: new Date(Date.now() + 400 * 864e5).toISOString().slice(0, 10) })).status, 400); // > 6 months
});

// ---- NFR-09 / LOG
test('NFR-09/LOG-01: reports and the audit log are immutable', async () => {
  assert.throws(() => db.run("UPDATE reports SET body = '{}'"), /immutable/);
  assert.throws(() => db.run('DELETE FROM reports'), /immutable/);
  assert.throws(() => db.run("UPDATE audit SET action = 'x'"), /append-only/);
  assert.throws(() => db.run('DELETE FROM audit'), /append-only/);
});

test('SEC-12: key rotation pauses, rotates, verifies and resumes', async () => {
  assert.equal((await api('bob', 'POST', '/admin/rotate-keys')).status, 403);
  const r = await api('carol', 'POST', '/admin/rotate-keys');
  assert.equal(r.status, 200);
  assert.equal((await api('alice', 'GET', '/queue')).data.paused, false);
  assert.ok(audit('KEY_ROTATION_COMPLETED').length === 1);
  // jobs still work with the new keys
  const pid = await profileId('Java4Shell');
  const s = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.12.13'] });
  assert.equal((await waitFor('alice', s.data.job_id, ['Completed', 'Failed'])).status, 'Completed');
});

test('NFR-04: restart reconciliation never relaunches an already-launched scan', async () => {
  const { tenable } = await import('../src/tenable/client.js');
  const { run, get } = db;
  // Simulate a crash after Tenable accepted the launch but before we recorded it.
  await api('carol', 'POST', '/queue/pause');
  const pid = await profileId('Java4Shell');
  const s = await api('alice', 'POST', '/jobs', { profile_id: pid, targets: ['10.20.13.13'] });
  await waitFor('alice', s.data.job_id, ['Queued']);
  await sleep(800); // baseline captured
  const hist = await tenable.launch('mock-sched-102', ['10.20.13.13'], 'test');
  const old = new Date(Date.now() - 60000).toISOString();
  run("INSERT INTO batches(id, profile_id, scan_id, schedule_uuid, status, targets, job_ids, launched_intent_at) VALUES('crashed-batch', ?, '102', 'mock-sched-102', 'launching', ?, ?, ?)", pid, JSON.stringify(['10.20.13.13']), JSON.stringify([s.data.job_id]), old);
  await workerMod.reconcileLaunching();
  const j = (await api('alice', 'GET', `/jobs/${s.data.job_id}`)).data;
  assert.equal(j.status, 'Running'); assert.equal(j.tenable_history_id, null); // adopted (latest-status has no run id), not relaunched
  assert.ok(hist);
  assert.equal(get("SELECT COUNT(*) c FROM batches WHERE scan_id = '102'").c, 1);
  await api('carol', 'POST', '/queue/resume');
  assert.equal((await waitFor('alice', s.data.job_id, ['Completed', 'Failed'])).status, 'Completed');
});

// ---- documented Tenable API behaviour (developer.tenable.com)
test('TEN: launch is rejected with 429 at the documented 25-active-scan limit (HTML body), and nothing is launched', async () => {
  const { tenable, TenableError } = await import('../src/tenable/client.js');
  await mock('background', { count: 25 });
  await assert.rejects(() => tenable.launch('mock-sched-201', ['10.20.14.13'], 'test'), (e) => e instanceof TenableError && e.status === 429 && e.exhausted);
  await mock('background', { count: 0 });
  assert.equal(await tenable.activeScanCount(), 0); // GET /scans/count?active=true
});

test('TEN: stop is a no-op (409 handled) on a scan that is not pending/running/resuming', async () => {
  const { tenable } = await import('../src/tenable/client.js');
  assert.equal(await tenable.stop('mock-sched-201', 'test'), null);
});

test('TEN: latest-status returns only {status}; documented status values; stale-status guard keeps polling', async () => {
  const { tenable, ACTIVE_SCAN_STATUSES, DEAD_SCAN_STATUSES } = await import('../src/tenable/client.js');
  const s = await tenable.latestStatus('mock-sched-201', 'test');
  assert.deepEqual(Object.keys(s), ['status']);
  for (const st of ['pending', 'initializing', 'running', 'resuming', 'pausing', 'paused', 'processing', 'publishing', 'stopping']) assert.ok(ACTIVE_SCAN_STATUSES.has(st));
  for (const st of ['aborted', 'canceled', 'stopped', 'empty', 'imported']) assert.ok(DEAD_SCAN_STATUSES.has(st));
  assert.ok(!ACTIVE_SCAN_STATUSES.has('completed') && !DEAD_SCAN_STATUSES.has('completed'));
});

test('TEN: concurrent identical exports are shared (Tenable returns 409 for duplicates) and results are restricted to the requested IPs', async () => {
  const { tenable } = await import('../src/tenable/client.js');
  const args = { pluginIds: [100001], states: ['OPEN', 'REOPENED'], lastFound: 1000000000, ips: ['10.20.15.10', '10.20.15.12'], ctx: 'test' };
  const [a, b] = await Promise.all([tenable.exportVulns(args), tenable.exportVulns(args)]);
  assert.equal(a.length, 2); assert.deepEqual(a.map((r) => r.asset.ipv4).sort(), b.map((r) => r.asset.ipv4).sort());
  assert.ok(a.every((r) => r.state === 'OPEN' && !('completed_at' in r.scan)));
  const narrow = await tenable.exportVulns({ ...args, ips: ['10.20.15.10'] });
  assert.equal(narrow.length, 1);
});

test('TEN: a disabled/missing scan definition (403/404) fails the job without pausing the whole queue', async () => {
  const pid = (await api('bob', 'POST', '/profiles', { name: 'Broken Def', scan_defs: [{ scan_id: '999', schedule_uuid: 'no-such-scan' }], plugin_ids: [100001], scanner_group: 'lab-group', owner: 'VM', credentialed: false, next_review_date: new Date(Date.now() + 60 * 864e5).toISOString().slice(0, 10), safe_checks_attested: true })).data.id;
  const tr = await api('bob', 'POST', `/profiles/${pid}/test-run`, { targets: ['10.20.16.13'] });
  const job = await waitFor('bob', tr.data.job_id, ['Failed', 'Completed']);
  assert.equal(job.status, 'Failed'); assert.equal(job.failure_code, 'SCAN_DEFINITION_UNAVAILABLE');
  assert.equal((await api('bob', 'GET', '/queue')).data.paused, false);
});
