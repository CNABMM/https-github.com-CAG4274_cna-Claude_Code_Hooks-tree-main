// Roles and permissions (section 3). Roles come only from Okta groups (FR-02/FR-03); one group per role.
import { cfg } from './config.js';

export const ROLES = ['requester', 'approver', 'admin', 'auditor'];

const PERMS = {
  'scan.submit':      ['requester', 'approver'],
  'jobs.view_all':    ['approver', 'auditor', 'admin'], // admin sees job metadata only (needed for queue/kill-switch), never reports
  'reports.view_all': ['approver', 'auditor'],          // FR-20: requester (own), approver, auditor
  'job.stop':         ['approver', 'admin'],            // SEC-14
  'queue.control':    ['approver', 'admin'],            // SEC-14
  'profiles.manage':  ['approver'],                     // admin explicitly cannot edit profiles
  'lists.manage':     ['approver'],                     // deny list / permitted ranges - admin cannot
  'blackouts.manage': ['approver'],
  'settings.manage':  ['admin'],
  'keys.rotate':      ['admin'],
  'audit.view':       ['approver', 'auditor', 'admin'],
};
// Permissions that need phishing-resistant MFA or a step-up (SEC-11).
export const STEP_UP_PERMS = new Set(['job.stop', 'queue.control', 'profiles.manage', 'lists.manage', 'blackouts.manage', 'settings.manage', 'keys.rotate']);

export const can = (roles, perm) => (PERMS[perm] || []).some((r) => roles.includes(r));

/** Map Okta groups to roles. Returns { roles } or { error }. */
export function rolesFromGroups(groups) {
  const g = new Set(Array.isArray(groups) ? groups : []);
  const roles = ROLES.filter((r) => g.has(cfg.okta.groups[r]));
  if (!roles.length) return { error: 'NO_APPROVED_GROUP' }; // FR-03
  // Separation of duties: the platform admin cannot also approve scans / edit profiles / edit the deny list.
  if (roles.includes('admin') && roles.includes('approver')) return { error: 'ROLE_CONFLICT' };
  return { roles };
}
