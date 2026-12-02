// Metrics (NFR-06): queue depth, wait time, scan duration, failure rate, Tenable error rates.
import { get } from './db.js';

export const counters = { tenable_requests: 0, tenable_errors: 0, tenable_429: 0, tenable_5xx: 0, tenable_blocked: 0, jobs_failed: 0, jobs_completed: 0 };
export const inc = (k, n = 1) => { counters[k] = (counters[k] || 0) + n; };

export function renderMetrics() {
  const depth = get("SELECT COUNT(*) c FROM jobs WHERE status = 'Queued'").c;
  const running = get("SELECT COUNT(*) c FROM jobs WHERE status IN ('Running','Processing')").c;
  const oldest = get("SELECT MIN(created_at) t FROM jobs WHERE status = 'Queued'").t;
  const wait = oldest ? (Date.now() - Date.parse(oldest)) / 1000 : 0;
  const dur = get("SELECT AVG((julianday(finished_at) - julianday(started_at)) * 86400) s FROM jobs WHERE status = 'Completed' AND started_at IS NOT NULL").s || 0;
  const done = get("SELECT SUM(status = 'Failed') f, COUNT(*) n FROM jobs WHERE status IN ('Completed','Failed')");
  const failRate = done.n ? (done.f || 0) / done.n : 0;
  const lines = [
    ['vvs_queue_depth', 'gauge', depth], ['vvs_jobs_active', 'gauge', running], ['vvs_oldest_queued_wait_seconds', 'gauge', wait],
    ['vvs_scan_duration_seconds_avg', 'gauge', dur], ['vvs_job_failure_ratio', 'gauge', failRate],
    ...Object.entries(counters).map(([k, v]) => [`vvs_${k}_total`, 'counter', v]),
  ];
  return lines.map(([n, t, v]) => `# TYPE ${n} ${t}\n${n} ${v}`).join('\n') + '\n';
}
