import crypto from 'node:crypto';
import net from 'node:net';

export const now = () => new Date().toISOString();
export const uuid = () => crypto.randomUUID();
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
export const randomToken = (n = 32) => crypto.randomBytes(n).toString('base64url');
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function canonicalJson(v) {
  if (Array.isArray(v)) return '[' + v.map(canonicalJson).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonicalJson(v[k])).join(',') + '}';
  return JSON.stringify(v ?? null);
}

// ---- IPv4 helpers ----
export const isIPv4 = (s) => net.isIPv4(s);
export const ipToInt = (ip) => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);
export const intToIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');

/** Parse "a.b.c.d" or "a.b.c.d/n" into a normalised range, or null. */
export function parseCidr(text) {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(String(text).trim());
  if (!m || !net.isIPv4(m[1])) return null;
  const bits = m[2] === undefined ? 32 : Number(m[2]);
  if (bits > 32) return null;
  const size = 2 ** (32 - bits);
  const start = Math.floor(ipToInt(m[1]) / size) * size;
  return { start, end: start + size - 1, bits, text: `${intToIp(start)}/${bits}` };
}
export const ipInRange = (ip, r) => { const n = ipToInt(ip); return n >= r.start && n <= r.end; };
export const rangesOverlap = (a, b) => a.start <= b.end && b.start <= a.end;

// ---- CSV ----
/** Neutralise spreadsheet formula injection in exported cells (SEC-09). */
export function csvCell(v) {
  let s = v === null || v === undefined ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}
export const csvRow = (cells) => cells.map(csvCell).join(',') + '\r\n';

/** Minimal RFC4180 parser. */
export function parseCsvRows(text) {
  const rows = []; let row = []; let cell = ''; let q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c;
    } else if (c === '"' && cell === '') q = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cell); rows.push(row); row = []; cell = ''; }
    else cell += c;
  }
  if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
  return rows.filter((r) => r.some((c) => c.trim() !== ''));
}
