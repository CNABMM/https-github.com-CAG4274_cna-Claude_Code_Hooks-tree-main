// Target parsing and validation: FR-04, FR-06, FR-07, CAP-05, SEC-09, SEC-19.
import dns from 'node:dns/promises';
import net from 'node:net';
import { all, get } from './db.js';
import { getSetting } from './settings.js';
import { parseCidr, ipInRange, parseCsvRows, isIPv4 } from './util.js';

export const REASONS = {
  INVALID_FORMAT: 'Not a valid IPv4 address or FQDN',
  RANGE_NOT_ALLOWED: 'IP ranges and CIDR blocks are not allowed - list individual hosts',
  IPV6_UNSUPPORTED: 'IPv6 is not supported in this version',
  DUPLICATE: 'Duplicate target',
  DENY_LISTED: 'Target is on the deny list',
  OUT_OF_RANGE: 'Target is outside the permitted IP ranges',
  UNRESOLVABLE: 'FQDN could not be resolved',
  MULTI_IP: 'FQDN resolves to more than one IP address - choose one',
  OVER_REQUEST_LIMIT: 'Over the per-request target limit',
  DAILY_LIMIT: 'Over your daily target limit',
};

export const CSV_TEMPLATE = 'target,comment\r\n10.20.1.15,example IP address\r\nserver01.example.com,example FQDN\r\n';
export const CSV_MAX_BYTES = 100 * 1024;
export const HARD_INPUT_CAP = 1000;

const FQDN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/i;

/** SEC-09: size, MIME type and encoding checks; parsed server side only. Returns { targets } or throws {status,message}. */
export function parseCsvUpload(buf, contentType) {
  const fail = (status, message) => { throw Object.assign(new Error(message), { status }); };
  if (!Buffer.isBuffer(buf) || buf.length === 0) fail(400, 'Empty upload');
  if (buf.length > CSV_MAX_BYTES) fail(413, 'CSV is larger than 100 KB');
  const mime = String(contentType || '').split(';')[0].trim().toLowerCase();
  if (!['text/csv', 'application/csv', 'text/plain', 'application/vnd.ms-excel'].includes(mime)) fail(415, 'File must be a CSV (text/csv)');
  if (buf.includes(0)) fail(400, 'File is not a text CSV (binary content)');
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch { fail(400, 'CSV must be UTF-8 encoded'); }
  text = text.replace(/^﻿/, '');
  const rows = parseCsvRows(text);
  if (!rows.length) fail(400, 'CSV is empty');
  const header = rows[0].map((c) => c.trim().toLowerCase());
  const col = header.indexOf('target');
  if (col < 0) fail(400, 'CSV must have a header row with a "target" column - use the template');
  const targets = rows.slice(1).map((r) => (r[col] ?? '').trim()).filter(Boolean);
  if (!targets.length) fail(400, 'CSV contains no targets');
  if (targets.length > HARD_INPUT_CAP) fail(413, `CSV has more than ${HARD_INPUT_CAP} rows`);
  return { targets };
}

/** Comma / newline separated list (FR-04). */
export function parseTargetList(text) {
  return String(text || '').split(/[,\r\n]+/).map((s) => s.trim()).filter(Boolean);
}

const loadRanges = (table) => all(`SELECT cidr FROM ${table}`).map((r) => parseCidr(r.cidr)).filter(Boolean);

/** SEC-19: no role can override - there is deliberately no bypass parameter. */
export function checkIpPolicy(ip) {
  if (loadRanges('deny_list').some((r) => ipInRange(ip, r))) return 'DENY_LISTED';
  const permitted = loadRanges('permitted_ranges');
  if (!permitted.some((r) => ipInRange(ip, r))) return 'OUT_OF_RANGE'; // fail closed when nothing is permitted
  return null;
}

export const defaultResolver = async (fqdn) => {
  try { return [...new Set(await dns.resolve4(fqdn))]; } catch { return []; }
};

export function usedToday(cid) {
  const start = new Date(); start.setUTCHours(0, 0, 0, 0);
  return get(`SELECT COUNT(*) c FROM job_targets t JOIN jobs j ON j.id = t.job_id
              WHERE j.requester_cid = ? AND j.created_at >= ? AND j.status NOT IN ('Cancelled','Expired')`, cid, start.toISOString()).c;
}

/**
 * Validate raw targets. Returns { valid:[{input,ip,fqdn}], rejected:[{input,code,message}], needsPick:[{input,candidates}] }.
 * `picks` maps an FQDN input to the IP the user chose when it resolves to several (FR-07).
 */
export async function validateTargets(rawTargets, { cid, picks = {}, resolver = defaultResolver, applyLimits = true } = {}) {
  const valid = []; const rejected = []; const needsPick = [];
  const seenIps = new Set(); const seenInputs = new Set();
  const reject = (input, code) => rejected.push({ input, code, message: REASONS[code] });

  for (const raw of rawTargets) {
    const input = String(raw).trim();
    const key = input.toLowerCase();
    if (seenInputs.has(key)) { reject(input, 'DUPLICATE'); continue; }
    seenInputs.add(key);

    // Format
    if (/[/]/.test(input) || /^\d{1,3}(\.\d{1,3}){3}\s*-\s*\d/.test(input)) { reject(input, 'RANGE_NOT_ALLOWED'); continue; }
    let ip = null; let fqdn = null;
    if (net.isIPv6(input)) { reject(input, 'IPV6_UNSUPPORTED'); continue; } // OI-07 pending: IPv4 only for v1
    if (isIPv4(input)) ip = input;
    else if (FQDN_RE.test(input) && !/^[\d.]+$/.test(input)) fqdn = input.toLowerCase().replace(/\.$/, '');
    else { reject(input, 'INVALID_FORMAT'); continue; }

    // Resolution (FR-07)
    if (fqdn) {
      const ips = await resolver(fqdn);
      if (!ips.length) { reject(input, 'UNRESOLVABLE'); continue; }
      if (ips.length > 1) {
        const pick = picks[input] ?? picks[fqdn];
        if (!pick || !ips.includes(pick)) { needsPick.push({ input, candidates: ips }); continue; }
        ip = pick;
      } else ip = ips[0];
    }

    // Policy (SEC-19) - applies to the resolved IP, whatever the input form was
    const policy = checkIpPolicy(ip);
    if (policy) { reject(input, policy); continue; }
    if (seenIps.has(ip)) { reject(input, 'DUPLICATE'); continue; }
    seenIps.add(ip);
    valid.push({ input, ip, fqdn });
  }

  if (applyLimits) {
    const perReq = getSetting('max_targets_per_request');
    while (valid.length > perReq) { const t = valid.pop(); rejected.push({ input: t.input, code: 'OVER_REQUEST_LIMIT', message: REASONS.OVER_REQUEST_LIMIT }); }
    if (cid) {
      const room = Math.max(0, getSetting('daily_target_limit') - usedToday(cid));
      while (valid.length > room) { const t = valid.pop(); rejected.push({ input: t.input, code: 'DAILY_LIMIT', message: REASONS.DAILY_LIMIT }); }
    }
  }
  return { valid, rejected, needsPick };
}
