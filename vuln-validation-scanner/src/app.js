import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cfg } from './config.js';
import { loadSession, requireAuth, authRouter, csrfGuard, rateLimit } from './auth.js';
import { apiRouter } from './routes/api.js';
import { mockTenableRouter } from './tenable/mock.js';
import { renderMetrics } from './metrics.js';
import { can } from './rbac.js';

const publicDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', process.env.TRUST_PROXY || false);

  app.use((req, res, next) => { // security headers (ASVS V14)
    res.set({
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
      'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
      'Cross-Origin-Opener-Policy': 'same-origin', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    });
    if (cfg.secureCookies) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    if (req.path.startsWith('/api/') || req.path.startsWith('/auth/')) res.set('Cache-Control', 'no-store');
    next();
  });

  app.get('/healthz', (req, res) => res.json({ ok: true }));
  if (cfg.tenable.mode === 'mock') app.use('/mock-tenable', mockTenableRouter()); // simulator, never in production

  app.use(express.json({ limit: '100kb' }));
  app.use(loadSession);
  app.use(authRouter());

  app.get('/metrics', (req, res) => { // NFR-06
    const tokenOk = cfg.metricsToken && req.get('authorization') === `Bearer ${cfg.metricsToken}`;
    if (!tokenOk && !(req.user && can(req.user.roles, 'settings.manage'))) return res.status(401).end();
    res.type('text/plain').send(renderMetrics());
  });

  app.use('/api', csrfGuard, requireAuth, rateLimit, apiRouter());
  app.use(requireAuth, express.static(publicDir, { index: 'index.html', maxAge: 0 }));

  app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
    const status = err.type === 'entity.too.large' ? 413 : err.status || (err.type === 'entity.parse.failed' ? 400 : 500);
    if (status >= 500) console.error('[error]', err);
    if (req.path.startsWith('/api/')) return res.status(status).json({ error: status >= 500 ? 'Internal error' : err.message, code: err.code || (status === 413 ? 'TOO_LARGE' : undefined) });
    res.status(status).send('Error');
  });
  return app;
}
