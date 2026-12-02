// Result classification: FR-17, FR-18, RES-01..RES-08. Pure functions - no I/O - so they are easy to test.
//
// Per target exactly one of: fixed | still_open | not_affected | not_assessed (with a reason code).
// "not_assessed" is never downgraded to fixed / not_affected (FR-18): every path that lacks positive evidence that the
// profile's checks actually ran against exactly one asset ends in not_assessed.

export const RESULTS = { fixed: 'Fixed', still_open: 'Still open', not_affected: 'Not affected', not_assessed: 'Not assessed' };
export const REASON_TEXT = {
  unreachable: 'unreachable',
  authentication_failed: 'authentication failed',
  plugin_not_run: 'plugin not run',
  scan_timeout: 'scan timeout',
  asset_not_matched: 'ambiguous asset', // RES-08: shown as Not assessed (ambiguous asset)
};
const OPEN_STATES = new Set(['OPEN', 'REOPENED']);

/**
 * @param {object} p
 * @param {string} p.ip
 * @param {boolean|null} p.baselineFound   RES-01: finding was OPEN/REOPENED when baselined
 * @param {string[]} p.baselineAssets      asset UUIDs seen for this IP in the baseline
 * @param {object[]} p.records             export records for this IP, ALREADY restricted to this run (RES-04)
 * @param {object} p.profile               { plugin_ids, credentialed, evidence_plugin_id }
 * @param {object} p.ten                   { scanInfoPluginId, authFailurePluginIds }
 */
export function classifyTarget({ baselineFound, baselineAssets = [], records, profile, ten }) {
  const na = (reason_code) => ({ result: 'not_assessed', reason_code });
  const assets = new Set([...baselineAssets, ...records.map((r) => r.asset?.uuid).filter(Boolean)]);
  if (assets.size > 1) return na('asset_not_matched'); // RES-08: DHCP / NAT / duplicate assets

  const scanInfo = records.find((r) => r.plugin?.id === ten.scanInfoPluginId);
  if (!scanInfo) return na('unreachable'); // RES-03: no evidence any plugin ran against the host

  if (profile.credentialed) {
    const authFailed = records.some((r) => ten.authFailurePluginIds.includes(r.plugin?.id));
    const credOk = /credentialed checks\s*:\s*yes/i.test(scanInfo.output || '');
    if (authFailed || !credOk) return na('authentication_failed');
  }
  if (profile.evidence_plugin_id && !records.some((r) => r.plugin?.id === profile.evidence_plugin_id)) return na('plugin_not_run');

  const profilePlugins = new Set(profile.plugin_ids);
  const vulnRecs = records.filter((r) => profilePlugins.has(r.plugin?.id));
  if (vulnRecs.some((r) => OPEN_STATES.has(String(r.state).toUpperCase()))) return { result: 'still_open', reason_code: null };
  const sawFixed = vulnRecs.some((r) => String(r.state).toUpperCase() === 'FIXED');
  if (baselineFound || sawFixed) return { result: 'fixed', reason_code: null };
  return { result: 'not_affected', reason_code: null };
}

export const countResults = (targets) => {
  const c = { fixed: 0, still_open: 0, not_affected: 0, not_assessed: 0 };
  for (const t of targets) c[t.result]++;
  return c;
};

/** Pull "Plugin feed version" out of the scan-info plugin output, for the PDF/report metadata (FR-25). */
export function feedVersion(records, scanInfoPluginId) {
  for (const r of records) if (r.plugin?.id === scanInfoPluginId) { const m = /plugin feed version\s*:\s*(\S+)/i.exec(r.output || ''); if (m) return m[1]; }
  return null;
}
