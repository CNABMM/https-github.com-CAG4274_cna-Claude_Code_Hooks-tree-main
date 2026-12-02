// Sign-in via Okta OIDC (authorization code + PKCE) - FR-01..03, SEC-05, SEC-11.
// A development-only stand-in ('dev' mode) replaces Okta locally; it is refused in production by validateConfig().
import express from 'express';
import { createRemoteJWKSet, jwtVerify, customFetch } from 'jose';
import crypto from 'node:crypto';
import { cfg } from './config.js';
import { all, get, run } from './db.js';
import { audit } from './audit.js';
import { egressFetch, allowHost } from './egress.js';
import { rolesFromGroups, can, STEP_UP_PERMS } from './rbac.js';
import { now, randomToken, sha256 } from './util.js';
import { getSetting } from './settings.js';

const COOKIE = cfg.secureCookies ? '__Host-vvs_sid' : 'vvs_sid';
const cookieOpts = { httpOnly: true, sameSite: 'lax', secure: cfg.secureCookies, path: '/' };
const clientIp = (req) => req.ip;

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) { const i = part.indexOf('='); if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); }
  return out;
}

// ------------------------------------------------------------------ sessions
function createSession(res, { cid, email, roles, mfaOk }) {
  const sid = randomToken(32);
  run('INSERT INTO sessions(id_hash, cid, email, roles, mfa_ok, created_at, last_seen) VALUES(?,?,?,?,?,?,?)', sha256(sid), cid, email, JSON.stringify(roles), mfaOk ? 1 : 0, now(), now());
  res.cookie(COOKIE, sid, cookieOpts); // session cookie: no Max-Age
}
export function destroySession(req, res) {
  const sid = parseCookies(req)[COOKIE];
  if (sid) run('DELETE FROM sessions WHERE id_hash = ?', sha256(sid));
  res.clearCookie(COOKIE, cookieOpts);
}

/** Loads req.user from the session cookie, enforcing the 15-min idle and 8-hour absolute timeouts (SEC-11). */
export function loadSession(req, res, next) {
  const sid = parseCookies(req)[COOKIE];
  if (sid) {
    const s = get('SELECT * FROM sessions WHERE id_hash = ?', sha256(sid));
    if (s) {
      const idle = Date.now() - Date.parse(s.last_seen) > cfg.session.idleMs;
      const abs = Date.now() - Date.parse(s.created_at) > cfg.session.absoluteMs;
      if (idle || abs) {
        run('DELETE FROM sessions WHERE id_hash = ?', s.id_hash);
        audit({ cid: s.cid, email: s.email, roles: JSON.parse(s.roles) }, 'SESSION_EXPIRED', { detail: { reason: idle ? 'idle' : 'absolute' }, ip: clientIp(req) });
        res.clearCookie(COOKIE, cookieOpts);
      } else {
        run('UPDATE sessions SET last_seen = ? WHERE id_hash = ?', now(), s.id_hash);
        req.user = { cid: s.cid, email: s.email, roles: JSON.parse(s.roles), mfaOk: !!s.mfa_ok };
      }
    }
  }
  next();
}

export function requireAuth(req, res, next) {
  if (req.user) return next();
  if (req.originalUrl.startsWith('/api/')) return res.status(401).json({ error: 'Not signed in', code: 'UNAUTHENTICATED' });
  return res.redirect('/auth/login'); // AC-07: redirected to Okta, no local login
}

/** Server-side permission check on every API call (SEC-05). */
export const requirePerm = (perm) => (req, res, next) => {
  if (!can(req.user.roles, perm)) {
    audit(req.user, 'ACCESS_DENIED', { outcome: 'denied', ip: clientIp(req), detail: { perm, path: req.originalUrl.split('?')[0] } });
    return res.status(403).json({ error: 'You do not have permission to do this', code: 'FORBIDDEN' });
  }
  if (STEP_UP_PERMS.has(perm) && !req.user.mfaOk) {
    return res.status(401).json({ error: 'Phishing-resistant MFA / step-up required for this action', code: 'STEP_UP_REQUIRED' }); // SEC-11
  }
  next();
};

// ------------------------------------------------------------------ OIDC
let discovery; let jwks;
async function getDiscovery() {
  if (!discovery) {
    allowHost(cfg.okta.issuer);
    const r = await egressFetch(`${cfg.okta.issuer}/.well-known/openid-configuration`);
    if (!r.ok) throw new Error('OIDC discovery failed');
    discovery = await r.json();
    allowHost(discovery.token_endpoint); allowHost(discovery.jwks_uri); allowHost(discovery.authorization_endpoint);
    jwks = createRemoteJWKSet(new URL(discovery.jwks_uri), { [customFetch]: (url, opts) => egressFetch(url, opts) });
  }
  return discovery;
}

function finishLogin(req, res, { cid, email, groups, mfaOk }) {
  const ip = clientIp(req);
  if (!cid || !email) { audit(null, 'LOGIN_DENIED', { outcome: 'denied', ip, detail: { reason: 'MISSING_CLAIMS' } }); return res.status(403).send(denied('Your sign-in did not include the required identity claims.')); }
  const r = rolesFromGroups(groups);
  if (r.error) {
    audit({ cid, email, roles: [] }, 'LOGIN_DENIED', { outcome: 'denied', ip, detail: { reason: r.error } }); // FR-03 / AC-06
    return res.status(403).send(denied(r.error === 'ROLE_CONFLICT' ? 'Your account holds conflicting roles. Contact the VM team.' : 'Your account is not in an approved group for this portal.'));
  }
  createSession(res, { cid, email, roles: r.roles, mfaOk });
  audit({ cid, email, roles: r.roles }, 'LOGIN', { ip }); // LOG-01
  res.redirect('/');
}

const denied = (msg) => `<!doctype html><meta charset="utf-8"><title>Access denied</title><body style="font-family:system-ui;max-width:40rem;margin:4rem auto"><h1>Access denied</h1><p>${msg.replace(/</g, '&lt;')}</p>`;

export function authRouter() {
  const r = express.Router();
  r.use('/auth', (req, res, next) => { res.set('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"); next(); });

  r.get('/auth/login', async (req, res) => {
    if (cfg.authMode === 'dev') {
      const items = cfg.devUsers.map((u) => `<li><form method="post" action="/auth/dev"><input type="hidden" name="cid" value="${u.cid}"><button>${u.email} (${u.groups.join(', ') || 'no group'})</button></form></li>`).join('');
      return res.type('html').send(`<!doctype html><meta charset="utf-8"><title>Dev sign-in</title><body style="font-family:system-ui;max-width:44rem;margin:3rem auto"><h1>Development sign-in</h1><p><strong>Development only.</strong> Stand-in for Okta (AUTH_MODE=dev). Production uses Okta OIDC with PKCE and has no local accounts.</p><ul style="list-style:none;padding:0;display:grid;gap:.5rem">${items}</ul>`);
    }
    try {
      const d = await getDiscovery();
      const state = randomToken(16); const nonce = randomToken(16); const verifier = randomToken(48);
      const stepup = req.query.stepup === '1';
      run('INSERT INTO auth_txn(state, verifier, nonce, stepup, created_at) VALUES(?,?,?,?,?)', state, verifier, nonce, stepup ? 1 : 0, now());
      run('DELETE FROM auth_txn WHERE created_at < ?', new Date(Date.now() - 10 * 60000).toISOString());
      const u = new URL(d.authorization_endpoint);
      Object.entries({
        client_id: cfg.okta.clientId, response_type: 'code', scope: cfg.okta.scopes, redirect_uri: `${cfg.baseUrl}/auth/callback`,
        state, nonce, code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
        ...(stepup ? { acr_values: cfg.okta.stepUpAcr, max_age: '0', prompt: 'login' } : {}),
      }).forEach(([k, v]) => u.searchParams.set(k, v));
      res.redirect(u.toString());
    } catch (e) { console.error('[auth]', e.message); res.status(502).send(denied('Sign-in is temporarily unavailable.')); }
  });

  r.get('/auth/callback', async (req, res) => {
    const ip = clientIp(req);
    try {
      const txn = get('SELECT * FROM auth_txn WHERE state = ?', String(req.query.state || ''));
      if (!txn || !req.query.code) throw new Error('bad state');
      run('DELETE FROM auth_txn WHERE state = ?', txn.state); // single use
      const d = await getDiscovery();
      const body = new URLSearchParams({ grant_type: 'authorization_code', code: String(req.query.code), redirect_uri: `${cfg.baseUrl}/auth/callback`, client_id: cfg.okta.clientId, code_verifier: txn.verifier });
      if (cfg.okta.clientSecret) body.set('client_secret', cfg.okta.clientSecret);
      const tr = await egressFetch(d.token_endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body });
      if (!tr.ok) throw new Error(`token endpoint ${tr.status}`);
      const tok = await tr.json();
      const { payload } = await jwtVerify(tok.id_token, jwks, { issuer: cfg.okta.issuer, audience: cfg.okta.clientId });
      if (payload.nonce !== txn.nonce) throw new Error('nonce mismatch');
      const c = cfg.okta.claims;
      // FR-02: identity comes only from the token.
      const amr = Array.isArray(payload.amr) ? payload.amr : [];
      const mfaOk = amr.some((m) => cfg.okta.phishingResistantAmr.includes(m)) || (txn.stepup && payload.acr === cfg.okta.stepUpAcr);
      finishLogin(req, res, { cid: payload[c.cid], email: payload[c.email], groups: payload[c.groups], mfaOk });
    } catch (e) {
      audit(null, 'LOGIN_FAILED', { outcome: 'denied', ip, detail: { reason: String(e.message).slice(0, 100) } });
      res.status(401).send(denied('Sign-in could not be completed. Please try again.'));
    }
  });

  r.post('/auth/dev', express.urlencoded({ extended: false }), (req, res) => {
    if (cfg.authMode !== 'dev') return res.status(404).end();
    const u = cfg.devUsers.find((x) => x.cid === req.body.cid);
    if (!u) return res.status(400).send('unknown user');
    finishLogin(req, res, { cid: u.cid, email: u.email, groups: u.groups, mfaOk: true });
  });

  r.post('/auth/logout', (req, res) => {
    if (req.user) audit(req.user, 'LOGOUT', { ip: clientIp(req) });
    destroySession(req, res);
    res.json({ ok: true });
  });
  return r;
}

// ------------------------------------------------------------------ CSRF + rate limiting
/** State-changing requests must carry a custom header (not sendable cross-site without CORS) and a same-origin Origin. */
export function csrfGuard(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method) || !req.originalUrl.startsWith('/api/')) return next();
  const origin = req.get('origin');
  if (origin && origin !== cfg.baseUrl) return res.status(403).json({ error: 'Cross-origin request blocked', code: 'CSRF' });
  if (req.get('x-requested-with') !== 'vvs') return res.status(403).json({ error: 'Missing request header', code: 'CSRF' });
  next();
}

const buckets = new Map();
export function rateLimit(req, res, next) {
  if (!req.user) return next();
  const limit = getSetting('api_rate_limit_per_minute');
  const minute = Math.floor(Date.now() / 60000);
  const b = buckets.get(req.user.cid);
  if (!b || b.minute !== minute) buckets.set(req.user.cid, { minute, n: 1 });
  else if (++b.n > limit) { res.set('Retry-After', '30'); return res.status(429).json({ error: 'Too many requests', code: 'RATE_LIMITED' }); }
  next();
}

export function purgeSessions() { run('DELETE FROM sessions WHERE created_at < ?', new Date(Date.now() - cfg.session.absoluteMs).toISOString()); }
void all;
