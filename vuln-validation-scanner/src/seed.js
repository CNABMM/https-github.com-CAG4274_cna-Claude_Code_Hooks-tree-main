// Development seed data. Never runs in production - there, VM populates profiles, ranges and the deny list.
import { get, run } from './db.js';
import { cfg } from './config.js';
import { now } from './util.js';
import { mockSeedProfiles } from './tenable/mock.js';

export function seedDev() {
  if (cfg.production) return;
  if (!get('SELECT 1 x FROM permitted_ranges LIMIT 1')) {
    run('INSERT INTO permitted_ranges(cidr, note, created_by, created_at) VALUES(?,?,?,?)', '10.20.0.0/16', 'Lab range (dev seed)', 'seed', now());
    run('INSERT INTO deny_list(cidr, note, created_by, created_at) VALUES(?,?,?,?)', '10.20.99.0/24', 'Critical lab hosts (dev seed)', 'seed', now());
  }
  if (!get('SELECT 1 x FROM profiles LIMIT 1') && cfg.tenable.mode === 'mock') {
    const review = new Date(Date.now() + 150 * 864e5).toISOString().slice(0, 10);
    for (const p of mockSeedProfiles()) {
      run('INSERT INTO profiles(name, description, scan_defs, plugin_ids, scanner_group, owner, credentialed, safe_checks_attested, attested_by, attested_at, next_review_date, status, test_run_passed, created_by, created_at, updated_at) VALUES(?,?,?,?,?,?,?,1,?,?,?,?,1,?,?,?)',
        p.name, p.description, JSON.stringify(p.scan_defs), JSON.stringify(p.plugin_ids), p.scanner_group, 'VM team (dev seed)', p.credentialed, 'seed', now(), review, 'active', 'seed', now(), now());
    }
  }
}
