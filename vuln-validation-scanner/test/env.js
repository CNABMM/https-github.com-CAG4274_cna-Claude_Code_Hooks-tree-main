// Must be imported first: configures an isolated, fast environment for integration tests.
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vvs-test-'));
const port = 3200 + Math.floor(Math.random() * 500);
Object.assign(process.env, {
  NODE_ENV: 'test', PORT: String(port), DB_PATH: path.join(dir, 'test.db'), LOG_DIR: path.join(dir, 'logs'),
  AUTH_MODE: 'dev', TENABLE_MODE: 'mock', MOCK_SCAN_SECONDS: '2', MOCK_INDEX_LAG_SECONDS: '1',
  SCAN_POLL_SECONDS: '1', PROCESS_POLL_SECONDS: '1', WORKER_TICK_MS: '250', TENABLE_EXPORT_POLL_MS: '30', TENABLE_BACKOFF_MS: '10',
  TENABLE_MAX_ATTEMPTS: '3', STATUS_GRACE_SECONDS: '5', WORKER_ENABLED: 'true',
});
export const BASE = `http://localhost:${port}`;
