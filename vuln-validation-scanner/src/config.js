// Central configuration. Everything comes from environment variables; nothing secret has a default
// that works in production (SEC-03).
import path from 'node:path';

const e = process.env;
const num = (v, d) => (v === undefined || v === '' ? d : Number(v));
const list = (v, d = []) => (v ? v.split(',').map((s) => s.trim()).filter(Boolean) : d);

const production = e.NODE_ENV === 'production';
const port = num(e.PORT, 3000);
const baseUrl = (e.BASE_URL || `http://localhost:${port}`).replace(/\/$/, '');

export const cfg = {
  production,
  port,
  baseUrl,
  secureCookies: baseUrl.startsWith('https://'),
  dbPath: e.DB_PATH || path.resolve('data/vvs.db'),
  logDir: e.LOG_DIR || path.resolve('data/logs'),
  tls: { certFile: e.TLS_CERT_FILE, keyFile: e.TLS_KEY_FILE }, // SEC-07: TLS >= 1.2 when terminating here

  authMode: e.AUTH_MODE || (production ? 'oidc' : 'dev'), // 'dev' is a development-only stand-in for Okta
  okta: {
    issuer: (e.OKTA_ISSUER || '').replace(/\/$/, ''),
    clientId: e.OKTA_CLIENT_ID || '',
    clientSecret: e.OKTA_CLIENT_SECRET || '', // optional; PKCE public client by default (FR-01)
    scopes: e.OKTA_SCOPES || 'openid profile email groups',
    claims: { cid: e.OKTA_CLAIM_CID || 'cid', email: e.OKTA_CLAIM_EMAIL || 'email', groups: e.OKTA_CLAIM_GROUPS || 'groups' },
    // One Okta group per role.
    groups: {
      requester: e.OKTA_GROUP_REQUESTER || 'VVS-Requesters',
      approver: e.OKTA_GROUP_APPROVER || 'VVS-VM-Approvers',
      admin: e.OKTA_GROUP_ADMIN || 'VVS-Platform-Admins',
      auditor: e.OKTA_GROUP_AUDITOR || 'VVS-Auditors',
    },
    phishingResistantAmr: list(e.OKTA_PR_AMR, ['hwk']), // SEC-11
    stepUpAcr: e.OKTA_STEPUP_ACR || 'urn:okta:loa:2fa:any',
  },

  tenable: {
    mode: e.TENABLE_MODE || (production ? 'live' : 'mock'), // 'mock' = built-in simulator
    baseUrl: (e.TENABLE_BASE_URL || 'https://cloud.tenable.com').replace(/\/$/, ''),
    maxAttempts: num(e.TENABLE_MAX_ATTEMPTS, 5),
    backoffBaseMs: num(e.TENABLE_BACKOFF_MS, 1000), // TEN-07
    exportPollMs: num(e.TENABLE_EXPORT_POLL_MS, 3000),
    exportTimeoutMs: num(e.TENABLE_EXPORT_TIMEOUT_MS, 15 * 60 * 1000),
    // Plugin IDs used for RES-03. Defaults are commonly used ones - confirm in the PoC (OI-03).
    scanInfoPluginId: num(e.TENABLE_SCAN_INFO_PLUGIN, 19506),
    authFailurePluginIds: list(e.TENABLE_AUTH_FAILURE_PLUGINS, ['21745', '104410', '110385']).map(Number),
  },
  mock: {
    scanSeconds: num(e.MOCK_SCAN_SECONDS, 20),
    indexLagSeconds: num(e.MOCK_INDEX_LAG_SECONDS, 5),
    backgroundRunning: num(e.MOCK_BACKGROUND_RUNNING, 0),
  },

  secrets: { provider: e.SECRETS_PROVIDER || (production ? '' : 'env') }, // SEC-03
  smtp: { host: e.SMTP_HOST || '', port: num(e.SMTP_PORT, 25), secure: e.SMTP_SECURE === 'true', user: e.SMTP_USER || '', pass: e.SMTP_PASS || '', from: e.MAIL_FROM || 'vvs-noreply@example.invalid' },
  siem: { url: e.SIEM_URL || '', token: e.SIEM_TOKEN || '' },
  adminAlertEmail: e.ADMIN_ALERT_EMAIL || '',
  metricsToken: e.METRICS_TOKEN || '',

  worker: {
    enabled: e.WORKER_ENABLED !== 'false',
    tickMs: num(e.WORKER_TICK_MS, 5000),
    pollSeconds: num(e.SCAN_POLL_SECONDS, 60), // FR-14
    processPollSeconds: num(e.PROCESS_POLL_SECONDS, 20),
    // latest-status can still report the PREVIOUS run's terminal status right after a launch. Ignore a terminal status
    // until we have seen the run active, or this many seconds have passed.
    staleStatusGraceSeconds: num(e.STATUS_GRACE_SECONDS, 120),
  },

  // Sessions are fixed by SEC-11 and deliberately not configurable.
  session: { idleMs: 15 * 60 * 1000, absoluteMs: 8 * 60 * 60 * 1000 },

  devUsers: [
    { cid: 'C100001', email: 'alice.requester@example.test', groups: [e.OKTA_GROUP_REQUESTER || 'VVS-Requesters'] },
    { cid: 'C100002', email: 'bob.approver@example.test', groups: [e.OKTA_GROUP_APPROVER || 'VVS-VM-Approvers'] },
    { cid: 'C100003', email: 'carol.admin@example.test', groups: [e.OKTA_GROUP_ADMIN || 'VVS-Platform-Admins'] },
    { cid: 'C100004', email: 'dave.auditor@example.test', groups: [e.OKTA_GROUP_AUDITOR || 'VVS-Auditors'] },
    { cid: 'C100005', email: 'erin.requester@example.test', groups: [e.OKTA_GROUP_REQUESTER || 'VVS-Requesters'] },
    { cid: 'C100009', email: 'mallory.nogroup@example.test', groups: [] },
  ],
};

export function validateConfig() {
  const problems = [];
  if (production) {
    if (cfg.authMode !== 'oidc') problems.push('AUTH_MODE must be oidc in production (no local accounts, FR-01)');
    if (cfg.tenable.mode !== 'live') problems.push('TENABLE_MODE must be live in production');
    if (!cfg.secureCookies && !cfg.tls.certFile) problems.push('BASE_URL must be https (or TLS_CERT_FILE/TLS_KEY_FILE set) in production (SEC-07)');
    if (!cfg.secrets.provider || cfg.secrets.provider === 'env') problems.push('SECRETS_PROVIDER must name a registered secrets-manager provider in production (SEC-03)');
    if (!cfg.smtp.host) problems.push('SMTP_HOST is required in production');
  }
  if (cfg.authMode === 'oidc' && (!cfg.okta.issuer || !cfg.okta.clientId)) problems.push('OKTA_ISSUER and OKTA_CLIENT_ID are required when AUTH_MODE=oidc');
  if (problems.length) throw new Error('Invalid configuration:\n - ' + problems.join('\n - '));
}
