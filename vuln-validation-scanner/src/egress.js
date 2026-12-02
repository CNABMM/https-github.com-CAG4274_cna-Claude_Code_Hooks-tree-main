// Application-level outbound allow list (defence in depth for SEC-06; the network firewall is the real control).
const allowed = new Set();

export const allowHost = (urlOrHost) => {
  if (!urlOrHost) return;
  try { allowed.add(new URL(urlOrHost).host); } catch { allowed.add(urlOrHost); }
};

export async function egressFetch(url, opts = {}) {
  const u = new URL(url);
  if (!allowed.has(u.host)) throw new Error(`EGRESS_BLOCKED: ${u.host} is not an approved destination`);
  const { timeoutMs, ...rest } = opts;
  return fetch(url, { redirect: 'error', signal: AbortSignal.timeout(timeoutMs || 30000), ...rest });
}
