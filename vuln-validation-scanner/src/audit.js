// Audit logging (LOG-01) with SIEM forwarding (LOG-02). The table is append-only (triggers in db.js);
// retention (LOG-03) is a database/records-policy matter - nothing in the app deletes rows.
import fs from 'node:fs';
import path from 'node:path';
import { db, all, get } from './db.js';
import { cfg } from './config.js';
import { now } from './util.js';
import { egressFetch } from './egress.js';

fs.mkdirSync(cfg.logDir, { recursive: true });
const jsonl = path.join(cfg.logDir, 'audit.jsonl');
let stmt;

/** actor: {cid,email,roles} or null for the system. */
export function audit(actor, action, { jobId = null, tenableScanId = null, outcome = 'ok', ip = null, detail = null } = {}) {
  stmt ||= db.prepare('INSERT INTO audit(ts,actor_cid,actor_email,actor_roles,action,outcome,job_id,tenable_scan_id,source_ip,detail) VALUES(?,?,?,?,?,?,?,?,?,?)');
  const rec = {
    ts: now(), actor_cid: actor?.cid ?? 'system', actor_email: actor?.email ?? null,
    actor_roles: actor?.roles ? actor.roles.join(',') : null, action, outcome,
    job_id: jobId, tenable_scan_id: tenableScanId, source_ip: ip, detail: detail ? JSON.stringify(detail) : null,
  };
  stmt.run(rec.ts, rec.actor_cid, rec.actor_email, rec.actor_roles, rec.action, rec.outcome, rec.job_id, rec.tenable_scan_id, rec.source_ip, rec.detail);
  try { fs.appendFileSync(jsonl, JSON.stringify(rec) + '\n'); } catch { /* disk issues must not break requests */ }
  if (cfg.siem.url) {
    egressFetch(cfg.siem.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${cfg.siem.token}` },
      body: JSON.stringify({ event: rec, sourcetype: 'vvs:audit' }),
    }).catch(() => {});
  }
}

/** SIEM alert events (LOG-02). */
export function alertEvent(kind, detail = {}, actor = null) {
  audit(actor, `ALERT_${kind}`, { outcome: 'alert', detail });
  console.warn(`[ALERT] ${kind}`, JSON.stringify(detail));
}

const since = (minutes) => new Date(Date.now() - minutes * 60000).toISOString();

export function checkRejectionSpike(actor) {
  const n = get("SELECT COUNT(*) c FROM audit WHERE actor_cid = ? AND action = 'TARGET_REJECTED' AND ts > ?", actor.cid, since(10)).c;
  if (n >= 10 && !get("SELECT 1 x FROM audit WHERE actor_cid = ? AND action = 'ALERT_REPEATED_REJECTIONS' AND ts > ?", actor.cid, since(10)))
    alertEvent('REPEATED_REJECTIONS', { cid: actor.cid, rejections_10min: n }, actor);
}

export function checkVolume(actor, usedToday, dailyLimit) {
  if (usedToday >= 0.8 * dailyLimit && !get("SELECT 1 x FROM audit WHERE actor_cid = ? AND action = 'ALERT_UNUSUAL_SCAN_VOLUME' AND ts > ?", actor.cid, since(60 * 24)))
    alertEvent('UNUSUAL_SCAN_VOLUME', { cid: actor.cid, targets_today: usedToday, daily_limit: dailyLimit }, actor);
}

export function queryAudit({ limit = 200, before, cid, action, jobId } = {}) {
  const w = []; const p = [];
  if (before) { w.push('id < ?'); p.push(Number(before)); }
  if (cid) { w.push('actor_cid = ?'); p.push(cid); }
  if (action) { w.push('action LIKE ?'); p.push(action + '%'); }
  if (jobId) { w.push('job_id = ?'); p.push(jobId); }
  return all(`SELECT * FROM audit ${w.length ? 'WHERE ' + w.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`, ...p, Math.min(Number(limit) || 200, 1000));
}
