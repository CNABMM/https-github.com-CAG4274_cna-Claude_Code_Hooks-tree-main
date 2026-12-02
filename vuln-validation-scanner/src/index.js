import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import { cfg, validateConfig } from './config.js';
import { allowHost } from './egress.js';
import { createApp } from './app.js';
import { seedDev } from './seed.js';
import { startWorker } from './worker.js';
import { purgeSessions } from './auth.js';
import { audit } from './audit.js';

validateConfig();
if (cfg.tenable.mode === 'mock') allowHost(cfg.baseUrl); else allowHost(cfg.tenable.baseUrl);
if (cfg.siem.url) allowHost(cfg.siem.url);
seedDev();

const app = createApp();
const server = cfg.tls.certFile
  ? https.createServer({ cert: fs.readFileSync(cfg.tls.certFile), key: fs.readFileSync(cfg.tls.keyFile), minVersion: 'TLSv1.2' }, app) // SEC-07
  : http.createServer(app);

server.listen(cfg.port, () => {
  console.log(`Vulnerability Validation Scanner listening on ${cfg.baseUrl}  (auth=${cfg.authMode}, tenable=${cfg.tenable.mode})`);
  if (cfg.authMode === 'dev') console.warn('WARNING: AUTH_MODE=dev - development sign-in is enabled. Never use in production.');
  audit(null, 'SERVICE_STARTED', { detail: { version: '0.1.0' } });
  startWorker();
  setInterval(purgeSessions, 3600e3).unref();
});

for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 3000).unref(); });
