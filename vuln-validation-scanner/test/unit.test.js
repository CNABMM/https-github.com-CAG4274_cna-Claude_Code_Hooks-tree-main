import './env.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { classifyTarget, countResults } = await import('../src/results.js');
const { isAllowed } = await import('../src/tenable/client.js');
const { csvCell, parseCidr, ipInRange, canonicalJson } = await import('../src/util.js');
const { rolesFromGroups, can } = await import('../src/rbac.js');
const { parseCsvUpload, parseTargetList } = await import('../src/validation.js');
const { validateSetting } = await import('../src/settings.js');

const ten = { scanInfoPluginId: 19506, authFailurePluginIds: [21745] };
const rec = (plugin, state = 'OPEN', output = '', asset = 'a1') => ({ plugin: { id: plugin }, state, output, asset: { uuid: asset, ipv4: '10.0.0.1' } });
const info = (cred = 'yes', asset) => rec(19506, 'OPEN', `Credentialed checks : ${cred}`, asset);
const prof = { plugin_ids: [1, 2], credentialed: false };

test('classify: Still open / Fixed / Not affected', () => {
  assert.equal(classifyTarget({ baselineFound: true, records: [info(), rec(1)], profile: prof, ten }).result, 'still_open');
  assert.equal(classifyTarget({ baselineFound: true, records: [info()], profile: prof, ten }).result, 'fixed');
  assert.equal(classifyTarget({ baselineFound: false, records: [info()], profile: prof, ten }).result, 'not_affected');
  assert.equal(classifyTarget({ baselineFound: false, records: [info(), rec(2, 'FIXED')], profile: prof, ten }).result, 'fixed');
  assert.equal(classifyTarget({ baselineFound: false, records: [info(), rec(1, 'REOPENED')], profile: prof, ten }).result, 'still_open');
});

test('FR-18: no evidence the checks ran => Not assessed, never Fixed or Not affected', () => {
  for (const baselineFound of [true, false, null]) {
    const r = classifyTarget({ baselineFound, records: [], profile: prof, ten });
    assert.deepEqual(r, { result: 'not_assessed', reason_code: 'unreachable' });
  }
});

test('RES-03: credentialed profile needs successful authentication', () => {
  const cp = { ...prof, credentialed: true };
  assert.equal(classifyTarget({ baselineFound: true, records: [info('no'), rec(21745)], profile: cp, ten }).reason_code, 'authentication_failed');
  assert.equal(classifyTarget({ baselineFound: true, records: [info('no')], profile: cp, ten }).reason_code, 'authentication_failed');
  assert.equal(classifyTarget({ baselineFound: true, records: [info('yes')], profile: cp, ten }).result, 'fixed');
  // an auth failure outranks a stale-looking "open" finding: still not assessed
  assert.equal(classifyTarget({ baselineFound: true, records: [info('no'), rec(21745), rec(1)], profile: cp, ten }).result, 'not_assessed');
});

test('RES-07: plugin_not_run when profile requires evidence plugin', () => {
  assert.equal(classifyTarget({ baselineFound: true, records: [info()], profile: { ...prof, evidence_plugin_id: 99 }, ten }).reason_code, 'plugin_not_run');
});

test('RES-08: more than one asset for the target is ambiguous', () => {
  assert.equal(classifyTarget({ baselineFound: true, records: [info('yes', 'a1'), info('yes', 'a2')], profile: prof, ten }).reason_code, 'asset_not_matched');
  assert.equal(classifyTarget({ baselineFound: true, baselineAssets: ['old-asset'], records: [info('yes', 'a1')], profile: prof, ten }).reason_code, 'asset_not_matched');
});

test('countResults', () => assert.deepEqual(countResults([{ result: 'fixed' }, { result: 'fixed' }, { result: 'not_assessed' }]), { fixed: 2, still_open: 0, not_affected: 0, not_assessed: 1 }));

test('TEN-06: only the allow-listed Tenable endpoints may be called', () => {
  assert.ok(isAllowed('POST', '/scans/abc-123/launch'));
  assert.ok(isAllowed('GET', '/scans/55/latest-status'));
  assert.ok(isAllowed('GET', '/scanners')); assert.ok(isAllowed('GET', '/scans')); assert.ok(isAllowed('GET', '/scans/count?active=true'));
  assert.ok(isAllowed('POST', '/scans/5/stop')); assert.ok(isAllowed('POST', '/scans/5/force-stop')); // SEC-14 exceptions
  assert.ok(!isAllowed('POST', '/scans/5/pause')); assert.ok(!isAllowed('POST', '/scans/5/resume')); assert.ok(!isAllowed('GET', '/vulns/export/u/chunks/x'));
  assert.ok(isAllowed('POST', '/vulns/export')); assert.ok(isAllowed('GET', '/vulns/export/u-1/status')); assert.ok(isAllowed('GET', '/vulns/export/u-1/chunks/3'));
  // never create/edit scans, policies, credentials, users, scanners
  assert.ok(!isAllowed('POST', '/scans')); assert.ok(!isAllowed('PUT', '/scans/5')); assert.ok(!isAllowed('DELETE', '/scans/5'));
  assert.ok(!isAllowed('POST', '/policies')); assert.ok(!isAllowed('GET', '/credentials')); assert.ok(!isAllowed('POST', '/users'));
  assert.ok(!isAllowed('GET', '/scans/5/launch')); assert.ok(!isAllowed('POST', '/scans/5/../users'));
  assert.ok(!isAllowed('POST', '/scans/5/launch/extra'));
});

test('SEC-09: CSV export neutralises formula injection', () => {
  for (const s of ['=cmd|calc', '+1', '-1', '@SUM(A1)', '\tx']) assert.ok(csvCell(s).replace(/^"/, '').startsWith("'"), s);
  assert.equal(csvCell('plain'), 'plain'); assert.equal(csvCell('a,b'), '"a,b"');
});

test('CIDR helpers', () => {
  const r = parseCidr('10.20.0.0/16');
  assert.ok(ipInRange('10.20.255.1', r)); assert.ok(!ipInRange('10.21.0.1', r));
  assert.equal(parseCidr('10.20.1.5/24').text, '10.20.1.0/24'); assert.equal(parseCidr('999.1.1.1'), null); assert.equal(parseCidr('1.1.1.1/33'), null);
});

test('RBAC: roles come from groups; admin cannot also be approver', () => {
  assert.deepEqual(rolesFromGroups(['VVS-Requesters']).roles, ['requester']);
  assert.equal(rolesFromGroups([]).error, 'NO_APPROVED_GROUP'); assert.equal(rolesFromGroups(['Random']).error, 'NO_APPROVED_GROUP');
  assert.equal(rolesFromGroups(['VVS-Platform-Admins', 'VVS-VM-Approvers']).error, 'ROLE_CONFLICT');
  assert.ok(!can(['admin'], 'profiles.manage')); assert.ok(!can(['admin'], 'lists.manage')); assert.ok(!can(['admin'], 'reports.view_all'));
  assert.ok(can(['auditor'], 'reports.view_all')); assert.ok(!can(['auditor'], 'scan.submit'));
});

test('FR-04: target list and CSV parsing', () => {
  assert.deepEqual(parseTargetList('10.0.0.1, host.example.com\n10.0.0.2'), ['10.0.0.1', 'host.example.com', '10.0.0.2']);
  assert.deepEqual(parseCsvUpload(Buffer.from('﻿target,comment\r\n10.0.0.1,x\r\n"a.example.com",y'), 'text/csv; charset=utf-8').targets, ['10.0.0.1', 'a.example.com']);
});

test('FR-22: setting bounds', () => {
  assert.ok(validateSetting('queue_threshold', 25)); assert.equal(validateSetting('queue_threshold', 24), null);
  assert.ok(validateSetting('scan_time_limit_minutes', 481)); assert.equal(validateSetting('scan_time_limit_minutes', 480), null);
  assert.ok(validateSetting('queue_threshold', 1.5)); assert.ok(validateSetting('nope', 1));
});

test('canonicalJson is key-order independent', () => assert.equal(canonicalJson({ b: 1, a: [2, { d: 1, c: 2 }] }), canonicalJson({ a: [2, { c: 2, d: 1 }], b: 1 })));

const { runRecords } = await import('../src/worker.js');
test('RES-04: results are tied to this run (by scan_uuid, or by schedule + start time for an adopted run)', () => {
  const t = (iso) => new Date(iso).toISOString();
  const recs = [
    { scan: { uuid: 'run-new', schedule_uuid: 'S1', started_at: t('2026-12-02T10:00:10Z') }, asset: { ipv4: '1.1.1.1' } },
    { scan: { uuid: 'run-new', schedule_uuid: 'S1', started_at: t('2026-12-02T10:00:10Z') }, asset: { ipv4: '1.1.1.2' } },
    { scan: { uuid: 'run-old', schedule_uuid: 'S1', started_at: t('2026-12-01T09:00:00Z') }, asset: { ipv4: '1.1.1.1' } },
    { scan: { uuid: 'run-other', schedule_uuid: 'S2', started_at: t('2026-12-02T10:00:20Z') }, asset: { ipv4: '1.1.1.3' } },
  ];
  assert.equal(runRecords(recs, { history_id: 'run-new' }).length, 2);
  const adopted = runRecords(recs, { history_id: null, schedule_uuid: 'S1', launched_intent_at: t('2026-12-02T10:00:00Z') });
  assert.deepEqual(adopted.map((r) => r.scan.uuid), ['run-new', 'run-new']); // not the older run, not another scan definition
});
