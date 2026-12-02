# Vulnerability Validation Scanner

Self-service portal that lets authorised CNA asset owners confirm a vulnerability is fixed, using VM-approved
scan profiles on top of the Tenable Vulnerability Management API. Built from *Vulnerability Validation Scanner –
Requirements Traceability Matrix v2.0*.

Requesters pick a profile, enter IPs/FQDNs (or upload a CSV), and get a report: **Fixed**, **Still open**,
**Not affected** or **Not assessed** (with a reason code), plus an email with a link.

## Run it (development)

Requires Node 22.5+ (uses the built-in `node:sqlite`).

```bash
npm install
npm start            # http://localhost:3000
npm test             # unit + end-to-end tests against the simulator
```

Out of the box it runs with **no external dependencies**:

* `AUTH_MODE=dev` – a development-only sign-in page stands in for Okta (six canned users, one per role plus one
  with no group). **Refused in production.**
* `TENABLE_MODE=mock` – a built-in Tenable simulator is mounted at `/mock-tenable` and is called over real HTTP
  by the same client code that talks to Tenable. **Refused in production.**
* Emails are written to the `outbox` table (and console) unless `SMTP_HOST` is set.
* Seed data: permitted range `10.20.0.0/16`, deny-listed `10.20.99.0/24`, two active profiles.

### Simulator behaviour

Outcome is driven by the **last digit of the target IP** (e.g. `10.20.1.10`):

| Last digit | Simulated host | Report result |
|---|---|---|
| 0 | vulnerable before and after | Still open |
| 2, 4, 6 | vulnerable before, fixed now | Fixed |
| 1, 3, 5 | never vulnerable | Not affected |
| 7 | no scan data (unreachable) | Not assessed (unreachable) |
| 8 | credential authentication fails | Not assessed (authentication failed) on the credentialed profile |
| 9 | two Tenable assets share the IP | Not assessed (ambiguous asset) |

Tenable-side knobs (no auth, dev only): `POST /mock-tenable/_admin/background {"count":22}` (scans already running –
AC-02), `/_admin/fail {"status":429,"count":50}` (AC-10), `/_admin/scanner {"name":"lab-scanner-1","offline":true}`.
Speed it up with `MOCK_SCAN_SECONDS`, `SCAN_POLL_SECONDS`, `WORKER_TICK_MS`.

## Production configuration

All via environment variables (see `src/config.js`). `NODE_ENV=production` makes startup fail unless:

* `AUTH_MODE=oidc` with `OKTA_ISSUER`, `OKTA_CLIENT_ID`; Okta groups mapped via `OKTA_GROUP_{REQUESTER,APPROVER,ADMIN,AUDITOR}`;
  token claims `cid`/`email`/`groups` (override with `OKTA_CLAIM_*`). Authorization code + PKCE.
* `TENABLE_MODE=live`, `TENABLE_BASE_URL`.
* `SECRETS_PROVIDER` names a registered secrets-manager provider (`registerSecretsProvider()` in `src/secrets.js`;
  contract documented there). The `env` provider is development only.
* `BASE_URL` is https (or `TLS_CERT_FILE`/`TLS_KEY_FILE`, TLS ≥ 1.2), and `SMTP_HOST` is set.
* Optional: `SIEM_URL`/`SIEM_TOKEN`, `ADMIN_ALERT_EMAIL`, `METRICS_TOKEN`, `TRUST_PROXY`.

## How it works

```
Browser ─ Okta OIDC ─> Express API ──> SQLite (jobs, targets, batches, reports, audit)
                          │                         ▲
                          └── worker loop ──────────┘
                               baseline → capacity check → launch → poll → export → classify → report → email
                                              │
                                        Tenable client (allow-listed endpoints, backoff, export semaphore)
```

* **Queue/worker** (`src/worker.js`): persistent in SQLite. Before launching it checks scanners online and running
  scans vs the threshold, per-user limits, blackouts, and that the scan definition is free. Compatible queued jobs
  for the same profile are batched into one launch (CAP-02) and results are split back per job. Intent is recorded
  *before* calling Tenable so a crash is reconciled (adopt or abandon) rather than relaunched (NFR-04).
* **Results** (`src/results.js`, pure functions): baseline of OPEN/REOPENED findings taken before launch; results
  are matched to this run via the export's `scan.uuid` = history ID (RES-04); a target is "assessed" only if the
  scan-info plugin shows the host was scanned (and, for credentialed profiles, authentication succeeded). Anything
  without positive evidence is *Not assessed*, never Fixed/Not affected (FR-18).
* **Tenable client** (`src/tenable/client.js`): endpoint allow-list enforced in code (TEN-06), 429/5xx retries with
  exponential backoff and `Retry-After` (TEN-07); on exhaustion the queue is paused and the admin alerted.
* **Security**: server-side RBAC on every route, object-level checks with UUIDv4 ids (AC-05/AC-11), CSRF header +
  origin checks, strict CSP, 15 min idle / 8 h absolute sessions, append-only audit log and immutable reports
  (DB triggers), SIEM forwarding, formula-injection-safe CSV, outbound host allow-list.

## Tenable API alignment

The client (`src/tenable/client.js`) and simulator follow developer.tenable.com (researched Dec 2026, each topic
independently re-verified). Behaviour the code depends on:

| Area | Documented behaviour used |
|---|---|
| Auth | `X-ApiKeys: accessKey=…;secretKey=…` (no spaces, no trailing `;`) |
| Launch | `POST /scans/{schedule_uuid or id}/launch`, body `{alt_targets:[…]}` → `{scan_uuid}`. **429 is also returned above 25 active scans per container**, with an HTML body |
| Status | `GET /scans/{id}/latest-status` → `{status}` only (no run id). 15 values; those counting as active are pending, initializing, running, resuming, pausing, paused, processing, publishing, stopping |
| Capacity | `GET /scans/count?active=true` → `{count}`; `GET /scans` for per-definition busy state; `GET /scanners` (`status` on/off, `groups[]`, `loaded_plugin_set`) |
| Stop | `POST /scans/{id}/stop` only for pending/running/resuming (else 409); stopping/publishing use `POST /scans/{id}/force-stop` |
| Export | `POST /vulns/export` with uppercase `state`, `last_found`, `scan_uuid`, `num_assets` (50–5000); 409 + `active_job_id` for a duplicate in-progress export; status `QUEUED/PROCESSING/FINISHED/CANCELLED/ERROR`; chunks served as octet-stream, 400 until ready, expire after 24 h |
| Findings | no `scan.completed_at`; empty attributes omitted; plugin feed version is **not** a finding field (taken from the scan-info plugin output, falling back to the scanner's `loaded_plugin_set`) |

Decisions that follow from the docs:

* **Run identity (RES-04).** `latest-status` has no run id, so the run id is the `scan_uuid` returned by the launch. A run
  recovered after a crash (the launch happened but was not recorded) has no id; its findings are matched by schedule UUID
  + start time instead.
* **Stale status.** Right after a launch the endpoint may still report the *previous* run's terminal status. A terminal
  status is ignored until this run has been seen active, or `STATUS_GRACE_SECONDS` (default 120) have passed.
* **Baseline window.** Without a time filter Tenable exports only the last 30 days, so baseline exports set an explicit
  `last_found` floor; result exports use the scan start time plus the `scan_uuid` filter.
* **Duplicate exports.** Identical in-flight exports are shared in-process, and a 409 is resolved by following `active_job_id`.
* **429 on launch** can mean the container limit rather than request rate; the queue threshold is capped at 24 (below 25) to
  avoid it, and retry/backoff still applies. A 403/404 on launch (scan disabled / not found) fails the job with
  `SCAN_DEFINITION_UNAVAILABLE` instead of pausing the queue.

**Service-account privileges (SEC-01).** Launch, stop and status need *Scan Operator* with *Can Execute* on the profile
scans (`VM.VM_SCAN.VM_SCAN.LAUNCH`/`READ`); listing scans needs *Basic* + *Can View*; **`GET /scanners` needs
*Scan Manager* or `VM.VM_SENSOR.VM_SCANNER.READ`**, which Scan Operator does not include; exports need *Basic* or
`VM.VM_EXPLORE.VM_EXPLORE.EXPORT` plus *Can View* on the assets. Plan a custom role and prove it in the PoC (OI-06). A 403 on
the capacity calls pauses the queue.

**Still to confirm in the PoC** (the docs did not settle them): the rate-limit and concurrent-export numbers (those doc
pages returned HTTP 429 during research) and whether `Retry-After` is sent; the exact force-stop path; whether
`cidr_range` accepts a /32 (not used today, filtering is client-side); how scans started with `alt_targets` appear in
history (OI-01); whether 19506 and the credential-failure plugins (21745, 104410, 110385) appear in exports and whether
`last_found`/`scan_uuid` behave as assumed for informational plugins (OI-03); and the semantics of `creation_date` /
`last_modification_date` used when reconciling a crashed launch. Paused scans cannot be stopped with `/stop` and keep using
scanner capacity.

## Requirement coverage

| Area | Where |
|---|---|
| Sign-in, roles, group mapping (FR-01–03, §3) | `src/auth.js`, `src/rbac.js` |
| Submission, validation, deny list, CSV (FR-04–07, FR-24, CAP-05, SEC-09, SEC-19) | `src/validation.js`, `src/routes/api.js` |
| Queue, capacity, batching, limits, blackouts, kill switch (FR-08–15, CAP-01–05, SEC-14/15) | `src/worker.js`, `src/settings.js` |
| Results, report, PDF/CSV export (FR-16–20, FR-25, RES-01–08) | `src/results.js`, `src/worker.js`, `src/routes/api.js` |
| Profiles, settings bounds, audit (FR-21–23, FR-26–27) | `src/routes/api.js`, `src/settings.js`, `src/audit.js` |
| Tenable API (TEN-01–08), keys/rotation (SEC-01–03, SEC-12) | `src/tenable/client.js`, `src/secrets.js` |
| Logging, SIEM alerts, metrics (LOG-01/02, NFR-06) | `src/audit.js`, `src/metrics.js` (`GET /metrics`, Prometheus format) |
| Acceptance criteria AC-01…AC-12 | `test/flow.test.js` (AC-12 via the reconcile test) |

Not in app code (infrastructure / process): TLS termination, WAF, EDR/IDS allow-listing (SEC-17), firewall egress
rules (SEC-06; the app also enforces a host allow-list), DB backups/DR for RPO 15 min / RTO 4 h (NFR-05 – SQLite WAL
works with continuous-replication tools such as Litestream; move to a managed DB if your platform requires it),
log retention (LOG-03), capacity-model validation (CAP-06), ASVS L2 review and pen test (SEC-10), alert routing for
`/metrics` (NFR-06), WCAG audit (NFR-08 – semantic HTML, labels, focus styles, no colour-only status are in place).

## Spec gaps and decisions to confirm

1. **SEC-14 vs TEN-06.** The kill switch must stop running scans, but `POST /scans/{id}/stop` is not among the
   endpoints TEN-02…TEN-05 allow. It is allow-listed and tagged `SEC-14` in `ALLOWED_ENDPOINTS`. Remove that entry to
   follow TEN-06 literally (the kill switch will then only pause the queue), or amend the RTM.
2. **Baseline timing (RES-01).** NFR-01 caps submission at 10 s, but a Tenable export takes longer. The job is queued
   immediately and the baseline is captured by the worker *before launch*; a job cannot start without one.
3. **"Completed but nothing indexed" (RES-06).** After the bounded wait (default 15 min) with **no** data for the run,
   targets are reported *Not assessed (unreachable)* rather than failing the job – safe (never Fixed), and it is the
   only way an all-unreachable single-host job can satisfy AC-04. Export errors past the processing timeout do
   fail the job.
4. **Scanner "online" (FR-10).** Requires at least one online scanner whose group matches the profile's scanner group,
   not every scanner in the group.
5. **Timed-out scans** are stopped in Tenable (same endpoint as item 1) so the scan definition is freed; they are
   never relaunched.
6. **Role combinations.** A user in both the admin and approver groups is denied sign-in (separation of duties in §3).
   Platform admins can see job metadata and the audit log (needed to operate the queue) but not reports (FR-20).
7. **Open items still open:** OI-07 IPv6 (rejected as `IPV6_UNSUPPORTED`), OI-08 (hostnames never appear in emails;
   plugin output is never stored or shown), OI-09 (in-app audit viewer provided; SIEM forwarding also on), OI-10
   (default 24 h, admin-settable). OI-01–06 need the Tenable PoC; assumed API shapes are isolated in
   `src/tenable/client.js` and `src/config.js` (credential-failure plugin IDs, scan-info plugin 19506) and in how
   `GET /scanners` and `GET /scans` are interpreted in `src/worker.js`.
8. **Step-up MFA (SEC-11)** is read from the ID token (`amr` containing a phishing-resistant method, or the step-up
   `acr` after `/auth/login?stepup=1`). Approver/admin actions return `STEP_UP_REQUIRED` otherwise. Confirm the
   claim values with your Okta policy.
