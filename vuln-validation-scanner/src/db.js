import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { cfg } from './config.js';

fs.mkdirSync(path.dirname(cfg.dbPath), { recursive: true });
export const db = new DatabaseSync(cfg.dbPath);
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');

db.exec(`
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  scan_defs TEXT NOT NULL,            -- JSON [{scan_id, schedule_uuid}] (pool, CAP-03)
  plugin_ids TEXT NOT NULL,           -- JSON [int]
  scanner_group TEXT NOT NULL,
  owner TEXT NOT NULL,
  credentialed INTEGER NOT NULL DEFAULT 0,
  evidence_plugin_id INTEGER,         -- optional "plugin ran" evidence (RES-03/RES-07)
  safe_checks_attested INTEGER NOT NULL DEFAULT 0,
  attested_by TEXT, attested_at TEXT,
  next_review_date TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','retired')),
  test_run_passed INTEGER NOT NULL DEFAULT 0,
  test_run_job_id TEXT,
  created_by TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY,                -- UUIDv4 (SEC-08)
  requester_cid TEXT NOT NULL, requester_email TEXT NOT NULL,
  profile_id INTEGER NOT NULL REFERENCES profiles(id),
  profile_name TEXT NOT NULL,
  reference TEXT,
  is_test_run INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  baseline_status TEXT NOT NULL DEFAULT 'pending',   -- pending|done|failed
  baseline_attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
  wait_notified INTEGER NOT NULL DEFAULT 0,
  batch_id TEXT, tenable_scan_id TEXT, tenable_history_id TEXT,
  failure_code TEXT, failure_detail TEXT
);
CREATE INDEX IF NOT EXISTS jobs_status ON jobs(status, created_at);
CREATE INDEX IF NOT EXISTS jobs_requester ON jobs(requester_cid, created_at);

CREATE TABLE IF NOT EXISTS job_targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL REFERENCES jobs(id),
  input TEXT NOT NULL, ip TEXT NOT NULL, fqdn TEXT,
  baseline_found INTEGER,             -- RES-01 (null = not captured yet)
  baseline_assets TEXT,               -- JSON asset UUIDs seen at baseline (RES-08)
  result TEXT, reason_code TEXT
);
CREATE INDEX IF NOT EXISTS job_targets_job ON job_targets(job_id);

CREATE TABLE IF NOT EXISTS job_events (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL, ts TEXT NOT NULL, status TEXT NOT NULL, note TEXT);

CREATE TABLE IF NOT EXISTS batches (
  id TEXT PRIMARY KEY, profile_id INTEGER NOT NULL, scan_id TEXT NOT NULL, schedule_uuid TEXT NOT NULL,
  status TEXT NOT NULL,               -- launching|running|processing|done|failed|stopped
  targets TEXT NOT NULL,              -- JSON [ip]
  job_ids TEXT NOT NULL,              -- JSON [job id] (CAP-02 batch members)
  launched_intent_at TEXT NOT NULL, started_at TEXT, history_id TEXT,
  next_poll_at TEXT, process_started_at TEXT, finished_at TEXT,
  seen_active INTEGER NOT NULL DEFAULT 0   -- we have observed a non-terminal status for this run
);
CREATE TABLE IF NOT EXISTS scan_def_state (scan_id TEXT PRIMARY KEY, last_scan_uuid TEXT, last_launched_at TEXT);

CREATE TABLE IF NOT EXISTS reports (job_id TEXT PRIMARY KEY REFERENCES jobs(id), body TEXT NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS reports_no_update BEFORE UPDATE ON reports BEGIN SELECT RAISE(ABORT, 'reports are immutable'); END;
CREATE TRIGGER IF NOT EXISTS reports_no_delete BEFORE DELETE ON reports BEGIN SELECT RAISE(ABORT, 'reports are immutable'); END;

CREATE TABLE IF NOT EXISTS deny_list (id INTEGER PRIMARY KEY AUTOINCREMENT, cidr TEXT NOT NULL UNIQUE, note TEXT, created_by TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS permitted_ranges (id INTEGER PRIMARY KEY AUTOINCREMENT, cidr TEXT NOT NULL UNIQUE, note TEXT, created_by TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blackouts (id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL CHECK (scope IN ('global','range')), cidr TEXT, starts_at TEXT NOT NULL, ends_at TEXT NOT NULL, note TEXT, created_by TEXT, created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS sessions (id_hash TEXT PRIMARY KEY, cid TEXT NOT NULL, email TEXT NOT NULL, roles TEXT NOT NULL, mfa_ok INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS auth_txn (state TEXT PRIMARY KEY, verifier TEXT NOT NULL, nonce TEXT NOT NULL, stepup INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  actor_cid TEXT, actor_email TEXT, actor_roles TEXT,
  action TEXT NOT NULL, outcome TEXT NOT NULL DEFAULT 'ok',
  job_id TEXT, tenable_scan_id TEXT, source_ip TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS audit_actor ON audit(actor_cid, action, ts);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, to_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL, error TEXT);
`);

try { db.exec('ALTER TABLE batches ADD COLUMN seen_active INTEGER NOT NULL DEFAULT 0'); } catch { /* column already exists */ }

export const all = (sql, ...p) => db.prepare(sql).all(...p);
export const get = (sql, ...p) => db.prepare(sql).get(...p);
export const run = (sql, ...p) => db.prepare(sql).run(...p);
export function tx(fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
}
