# Testing personas

The development sign-in page (`AUTH_MODE=dev`, the default outside production) offers six canned users that stand in for
Okta. Each one maps to a single Okta group, exactly as in production. Use them to check that every role sees and can do
the right things, and is refused the rest.

> Development only. Production uses Okta OIDC with PKCE and has no local accounts; the app refuses to start in
> production with `AUTH_MODE=dev`.

## Setup

```bash
npm install
npm start                      # http://localhost:3000, simulator for Tenable, dev sign-in
```

Open http://localhost:3000, pick a persona. To test two personas at once, use a separate browser profile or a private
window per persona (sessions are cookies). Sessions end after 15 minutes idle or 8 hours total.

## The personas

| Persona | CID | Okta group | Role |
|---|---|---|---|
| alice.requester | C100001 | VVS-Requesters | Requester |
| erin.requester | C100005 | VVS-Requesters | Second requester (for cross-user checks) |
| bob.approver | C100002 | VVS-VM-Approvers | VM approver |
| carol.admin | C100003 | VVS-Platform-Admins | Platform admin |
| dave.auditor | C100004 | VVS-Auditors | Auditor |
| mallory.nogroup | C100009 | none | Not authorised |

### What each persona sees and can do

| Capability | alice / erin | bob | carol | dave | mallory |
|---|:-:|:-:|:-:|:-:|:-:|
| Sign in | yes | yes | yes | yes | **denied** |
| Submit a scan | yes | yes | no | no | n/a |
| See own jobs and reports | yes | yes | no | no | n/a |
| See all jobs | no | yes | metadata only | yes | n/a |
| Open any report | own only | yes | **no** | yes | n/a |
| Cancel a queued job | own only | own only | no | no | n/a |
| Stop a running job / kill switch | no | yes | yes | no | n/a |
| Pause / resume the queue | no | yes | yes | no | n/a |
| Manage scan profiles | no | yes | **no** | no | n/a |
| Manage deny list / permitted ranges | no | yes | **no** | no | n/a |
| Manage blackout windows | no | yes | no | no | n/a |
| Change system settings | no | view only | yes | view only | n/a |
| Rotate Tenable API keys | no | no | yes | no | n/a |
| View audit log | no | yes | yes | yes | n/a |

Navigation tabs per persona:

- **Requester:** New scan, Jobs
- **Approver:** New scan, Jobs, Profiles, Target policy, Queue & settings, Audit log
- **Admin:** Jobs, Target policy, Queue & settings, Audit log
- **Auditor:** Jobs, Target policy, Audit log

## Simulator target cheat-sheet

The simulated outcome is set by the **last digit** of the target IP. Seed data permits `10.20.0.0/16` and deny-lists
`10.20.99.0/24`.

| Last digit | Simulated host | Report result |
|---|---|---|
| 0 | Vulnerable before and after | Still open |
| 2, 4, 6 | Vulnerable before, fixed now | Fixed |
| 1, 3, 5 | Never vulnerable | Not affected |
| 7 | No scan data | Not assessed (unreachable) |
| 8 | Credential authentication fails | Not assessed (authentication failed) on the **Credentialed OpenSSH** profile |
| 9 | Two Tenable assets share the IP | Not assessed (ambiguous asset) |

A quick mixed request for the **Java4Shell Validation** profile: `10.20.1.10, 10.20.1.12, 10.20.1.13, 10.20.1.17, 10.20.1.19`.

## Scenarios per persona

### alice.requester (main happy path)

1. **Submit.** New scan, choose *Java4Shell Validation*, enter the mixed request above, add reference `INC0012345`, click
   **Check targets**, then **Confirm and submit**. Expect a job ID, status and queue position, with a 10-second refresh
   countdown that stops when the job finishes. *(AC-01, FR-08)*
2. **Report.** Open the job. Expect one result per target, a verified integrity hash, PDF and CSV downloads, and a
   timeline. The confirmation email (see the `outbox` table or console) contains counts only, no hostnames. *(FR-17, FR-19, FR-25)*
3. **Rejections.** Enter `10.20.99.5` (deny-listed), `8.8.8.8` (out of range), `10.20.1.0/24` (CIDR), `10.20.1.1-10.20.1.9`
   (range), `not-a-host`, and a repeated IP. Each is rejected with a reason code and the rest can still be submitted. *(AC-08)*
4. **CSV.** Download the template, upload it, and also try a file over 100 KB, a non-CSV file, and a CSV with no header
   row. Each bad file is refused with a clear message. *(SEC-09)*
5. **Unreachable and auth failure.** Submit `10.20.1.17` (Java4Shell) and `10.20.1.18` (Credentialed OpenSSH). Expect
   *Not assessed*, never *Fixed*. *(AC-04, AC-09)*
6. **Cancel.** Ask a carol or bob persona to pause the queue, submit, then **Cancel job** while it is Queued. Cancelling a
   running job must be refused. *(FR-12)*
7. **Limits.** Queue more than 5 jobs while paused: the sixth is refused. *(CAP-04)*

### erin.requester (isolation)

1. Open alice's job link (`#/jobs/<alice's job id>`). Expect **Access denied**, and an `ACCESS_DENIED` entry in the audit
   log. *(AC-05, AC-11)*
2. Edit the job id in the URL to a made-up UUID or `1`. Same result, no hint whether the job exists. *(SEC-08)*
3. Submit the same profile at the same time as alice. Both jobs finish, are batched into one launch, and each report
   contains only its own targets. *(AC-03)*

### bob.approver (administration of scanning)

1. **Profiles.** Create a profile, tick the safe-checks attestation, run **Test run** against lab targets, then **Activate**.
   Activation is refused until both the attestation and a passing test run exist. Editing scan definitions or plugins
   returns an active profile to draft. *(FR-21, SEC-13)*
2. **Target policy.** Add a deny-list entry and try to submit that IP as alice: it is rejected, and no role can override
   it. *(SEC-19, FR-26)*
3. **Blackout.** Add a global window covering now. New jobs stay queued until it is removed. *(SEC-15)*
4. **Stop.** While a job is Running, open it and **Stop scan**, or use the queue **Kill switch**. The scan stops, the queue
   pauses, and affected jobs show Stopped. *(SEC-14)*
5. **All jobs / reports.** *Jobs, Show all jobs*, open another user's report. Allowed, and recorded as `REPORT_VIEWED`.
6. Settings are visible but read-only; key rotation is not offered.

### carol.admin (platform operations, separation of duties)

1. **Queue & settings.** Change `queue_threshold` to 25: refused (hard cap 24). Set `scan_time_limit_minutes` to 481:
   refused (hard cap 480). A valid change is saved and appears in the audit log. *(FR-22, FR-23)*
2. **Pause / resume / kill switch.** Works. *(SEC-14)*
3. **Rotate keys.** Pauses the queue, rotates, verifies, resumes. *(SEC-12)*
4. **Must be refused:** opening any report (403), the Profiles page, adding to the deny list or permitted ranges, adding a
   blackout, and submitting a scan. *(Section 3, FR-20)*

### dave.auditor (read-only)

1. Can open every job and every report, and read the audit log.
2. No submit form, no cancel/stop, no pause, and no edit controls on Target policy. API calls to those endpoints return 403.

### mallory.nogroup (denied)

1. Sign-in is refused with "not in an approved group" and a `LOGIN_DENIED` audit entry. *(FR-03, AC-06)*
2. With no session at all, browsing to `/` redirects to sign-in and `/api/me` returns 401. *(AC-07)*

## Simulating Tenable problems

The simulator has unauthenticated controls (development only). Run these from a terminal while the app is running:

```bash
# AC-02: 22 scans already running in Tenable -> new jobs wait in the queue
curl -X POST localhost:3000/mock-tenable/_admin/background -H 'content-type: application/json' -d '{"count":22}'
# clear it
curl -X POST localhost:3000/mock-tenable/_admin/background -H 'content-type: application/json' -d '{"count":0}'

# AC-10: Tenable returns repeated 429s -> backoff, queue pauses, admin alerted
curl -X POST localhost:3000/mock-tenable/_admin/fail -H 'content-type: application/json' -d '{"status":429,"count":500}'
curl -X POST localhost:3000/mock-tenable/_admin/reset

# FR-10: a scanner goes offline
curl -X POST localhost:3000/mock-tenable/_admin/scanner -H 'content-type: application/json' -d '{"name":"lab-scanner-1","offline":true}'
```

To speed up demos, start the app with `MOCK_SCAN_SECONDS=6 SCAN_POLL_SECONDS=1 WORKER_TICK_MS=500`.

## Automated coverage

`npm test` runs the same scenarios headlessly against the simulator (44 tests). It uses these same personas, so a manual
pass and the automated pass should agree.
