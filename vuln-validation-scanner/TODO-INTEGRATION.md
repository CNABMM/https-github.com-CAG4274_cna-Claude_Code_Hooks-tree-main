# To-Do: wiring the app into Tenable and Okta

Today the app runs against a built-in Tenable simulator and a development sign-in. This list is what has to happen to
replace both with the real systems. Work top to bottom; each section ends with a check that proves it works.

Owners follow the RTM: **Okta admin**, **VM** (Vulnerability Management team), **Dev lead**, **Security**, **Platform**.

Legend: `[ ]` to do, **(code)** means a code change is needed, **(config)** means environment/admin work only.

---

## 0. Decisions and prerequisites

- [ ] **Environments.** Agree dev / test / prod. Each non-prod environment needs its own Tenable service account and its own
      scan definitions that target lab hosts only (NFR-07). Owner: VM, Security.
- [ ] **Public URL.** Pick the https URL users will browse to. It becomes `BASE_URL`, the Okta redirect URI and the host in
      email links. Cookies use the `__Host-` prefix, which requires https. Owner: Platform.
- [ ] **Secrets manager.** Name the product that will hold the Tenable keys. This blocks section 3. Owner: Security, Platform.
- [ ] **Open decisions that affect wiring:** OI-07 IPv6 (currently rejected), OI-08 hostnames in emails (currently never)
      and plugin output (currently never stored), OI-09 in-app audit viewer vs SIEM (both exist), OI-10 maximum queue age
      (default 24 h). Owners per the RTM.
- [ ] **Spec conflict to settle (SEC-14 vs TEN-06).** The kill switch needs `POST /scans/{id}/stop` and `/force-stop`,
      which TEN-02..05 do not list. They are allow-listed today. Decide: keep and amend the RTM, or remove the two
      entries from `ALLOWED_ENDPOINTS` in `src/tenable/client.js` (the kill switch then only pauses the queue).

---

## 1. Okta (sign-in, roles, MFA)

Owner: **Okta admin** (+ Dev lead for the claim checks).

### 1.1 Create the application
- [ ] Create an **OIDC web application**, grant type **Authorization Code** with **PKCE**. (The app works as a public
      client; set `OKTA_CLIENT_SECRET` only if your Okta policy requires a confidential client.)
- [ ] Sign-in redirect URI: `<BASE_URL>/auth/callback` (exact match).
- [ ] Note the **client ID** and the **issuer** URL. Use the issuer of the authorization server you will actually use
      (the org server, or a custom one such as `https://<org>.okta.com/oauth2/<id>`). The app reads
      `<issuer>/.well-known/openid-configuration` and validates the ID token's issuer and audience (= client ID).
- [ ] Restrict who can reach the app to the four groups below (assignments), so unapproved users never get a token.

### 1.2 Groups (one per role, FR-03 / section 3)
- [ ] Create four groups. Defaults the app expects (override with env vars):

  | Role | Default group name | Env var |
  |---|---|---|
  | Requester | `VVS-Requesters` | `OKTA_GROUP_REQUESTER` |
  | VM approver | `VVS-VM-Approvers` | `OKTA_GROUP_APPROVER` |
  | Platform admin | `VVS-Platform-Admins` | `OKTA_GROUP_ADMIN` |
  | Auditor | `VVS-Auditors` | `OKTA_GROUP_AUDITOR` |

- [ ] **Separation of duties:** nobody should be in both the admin and approver groups. The app denies sign-in for that
      combination (`ROLE_CONFLICT`), but fix it at the source too.
- [ ] Put the right people in the groups. Decide who owns membership; changes to admin membership must be monitored (SEC-18).

### 1.3 Token claims (FR-02: identity comes only from the token)
- [ ] Add a **groups** claim to the **ID token** for this app (filter to the `VVS-` groups). Default claim name `groups`
      (`OKTA_CLAIM_GROUPS`).
- [ ] Add a **CID** claim (the employee identifier). Default claim name `cid` (`OKTA_CLAIM_CID`). Map it from the right Okta
      profile attribute.
- [ ] Confirm the **email** claim is present (default `email`, `OKTA_CLAIM_EMAIL`).
- [ ] Confirm the scopes: `openid profile email groups` (`OKTA_SCOPES`). Adjust if your authorization server names the
      groups scope differently.

### 1.4 MFA and step-up (SEC-11)
- [ ] Authentication policy for the app: **phishing-resistant MFA** (FIDO2 / Okta FastPass), or MFA plus step-up for
      approver/admin actions.
- [ ] Find out what Okta puts in the ID token's `amr` claim for phishing-resistant sign-ins. The app treats a session as
      strong when `amr` contains a value in `OKTA_PR_AMR` (default `hwk`). **Verify with a real token** and adjust.
- [ ] Decide the step-up `acr` value Okta accepts. The app sends `acr_values=<OKTA_STEPUP_ACR>` (default
      `urn:okta:loa:2fa:any`), `prompt=login`, `max_age=0` when the user is sent to `/auth/login?stepup=1`. **Verify** that
      Okta honours it and returns the same `acr`.
- [ ] Idle (15 min) and absolute (8 h) timeouts are enforced by the app's own session; align the Okta session policy so
      users are not surprised.

### 1.5 Wire it up (config + small code items)
- [ ] Set: `AUTH_MODE=oidc`, `OKTA_ISSUER`, `OKTA_CLIENT_ID`, `BASE_URL`, and the group/claim overrides if you changed any.
- [ ] Allow outbound HTTPS from the app to the Okta issuer host (the app also enforces an in-code allow list, SEC-06).
- [ ] **(code, decision)** Sign-out only ends the app session. Add **RP-initiated logout** (end Okta's session too) if
      required. Not implemented.
- [ ] **(code, optional)** Cache/rotate the JWKS and handle Okta outages with a friendlier page than the current
      "Sign-in is temporarily unavailable".

### 1.6 Prove it
- [ ] Sign in as a member of each of the four groups: correct role, correct navigation tabs (see `TESTING-PERSONAS.md`).
- [ ] A user in **no** group is refused (`LOGIN_DENIED` in the audit log). A user missing the `cid` or `email` claim is refused.
- [ ] A user in both admin and approver groups is refused.
- [ ] Browsing to `/` with no session redirects to Okta; there is no local login page (AC-06, AC-07).
- [ ] An approver/admin action without phishing-resistant MFA returns the step-up prompt, and succeeds after step-up (SEC-11).
- [ ] The session ends after 15 minutes idle and after 8 hours.

---

## 2. Tenable (service account, scans, plugins)

Owner: **VM**, with **Dev lead** for the API proof of concept (PoC).

### 2.1 Service account and role (SEC-01 / SEC-02 / OI-06)
- [ ] Create **one dedicated service account per environment** (TEN-01). Generate its API keys (access + secret).
- [ ] Build a **least-privilege custom role** scoped through access groups. From the Tenable docs, the app needs:

  | Used for | Needs |
  |---|---|
  | Launch, stop, latest-status | *Scan Operator* with **Can Execute** (and Can View) on the validation scans, i.e. `VM.VM_SCAN.VM_SCAN.LAUNCH` / `READ` |
  | List scans and active-scan count | *Basic* + **Can View** (`VM.VM_SCAN.VM_SCAN.READ`) |
  | **List scanners** (capacity check) | **Scan Manager**, or `VM.VM_SENSOR.VM_SCANNER.READ`. *Scan Operator alone is not enough and returns 403, which pauses the queue* |
  | Vulnerability export | *Basic* or `VM.VM_EXPLORE.VM_EXPLORE.EXPORT`, plus **Can View** on the target assets |

- [ ] **Prove the account cannot** create or edit scans, policies, credentials, users or scanners (SEC-02), and cannot read
      scan credentials (SEC-04).
- [ ] Make sure the assets in the permitted ranges are inside the account's access group; otherwise exports return nothing
      for them and every host looks "unreachable".

### 2.2 Scan definitions (one set per profile)
- [ ] For every validation profile VM wants to offer, create a Tenable scan that is **enabled**, **on demand** (not
      scheduled), uses the right **scanner group**, **safe checks only**, **no denial-of-service plugin families**,
      production-safe throttling, and the right **credentials stored in Tenable** if the profile is credentialed.
      The app launches with `alt_targets`, so the saved target list is only a placeholder.
- [ ] Record, for each scan, its numeric **scan ID** and its **schedule UUID** (the app launches by schedule UUID, which
      Tenable recommends). Imported scans cannot be launched.
- [ ] For throughput (NFR-03, CAP-03) create a **pool of identical scan definitions** per busy profile; the app rotates
      launches across them and runs only one job per definition at a time (CAP-01).
- [ ] Record the **scanner group name** exactly as Tenable shows it. The profile's `scanner_group` must equal a scanner's
      group name or scanner name (see 2.5).

### 2.3 Plugin IDs (OI-03)
- [ ] For each profile, list the **vulnerability plugin IDs** that decide Fixed vs Still open.
- [ ] Confirm the **Nessus Scan Information** plugin ID (default `19506`, `TENABLE_SCAN_INFO_PLUGIN`). It is the evidence
      that a host was actually scanned.
- [ ] Confirm the **credential / authentication failure plugin IDs** for credentialed profiles (default
      `21745,104410,110385`, `TENABLE_AUTH_FAILURE_PLUGINS`) and that scan-information output contains
      `Credentialed checks : yes/no`. **Verify these appear in a real vulnerability export** (informational severity).
- [ ] Decide whether any profile needs an **evidence plugin** (`evidence_plugin_id`) to prove the checks ran.

### 2.4 Secrets manager (SEC-03 / SEC-12 / SEC-18)  **(code)**
- [ ] Store the Tenable keys in CNA's secrets manager only. Never in code, config files or logs.
- [ ] **Write the provider.** Implement the contract in `src/secrets.js` and register it, then set
      `SECRETS_PROVIDER=<name>`:

  ```js
  registerSecretsProvider('<name>', {
    async getTenableKeys()    { /* return { accessKey, secretKey } from the secrets manager */ },
    async rotateTenableKeys() { /* create new keys and store them in the secret */ },
  });
  ```

  There is no loader yet, so also **add an import** of the provider module in `src/index.js` before the server starts.
- [ ] **Rotation gap.** Rotating Tenable keys needs a Tenable user-keys API call that is **not** in the client's allow list
      (and should not be). Do the key creation inside the secrets-manager integration or a separate privileged job, and
      keep the app's `rotateTenableKeys()` as the orchestration hook (pause queue, rotate, verify, resume).
- [ ] Platform admins must have **no access** to the key's path in the secrets manager (SEC-18). Rotate every 90 days and
      immediately if exposed.

### 2.5 Wire it up (config)
- [ ] Set `TENABLE_MODE=live`, `TENABLE_BASE_URL` (default `https://cloud.tenable.com`), `SECRETS_PROVIDER`.
- [ ] Allow outbound HTTPS only to Tenable, Okta, the email relay, the secrets manager and the SIEM forwarder (SEC-06).
- [ ] Create the real **profiles** through the app (Profiles page) with the scan IDs, schedule UUIDs, plugin IDs and scanner
      group from 2.2 and 2.3, tick the **safe-checks attestation** (SEC-13), run a **test run** against lab hosts, then
      activate. (Seed data is development-only and does not run in production.)
- [ ] Load the **permitted IP ranges** and the **deny list** (Target policy page). With no permitted ranges every target
      is rejected, by design.
- [ ] Confirm how `GET /scanners` describes group membership. The app matches `profile.scanner_group` against
      `scanner.groups[].name`, `scanner.name` or `scanner.group`. Adjust `scannersFor()` in `src/worker.js` if real data differs.

### 2.6 PoC questions the docs did not settle (OI-01, OI-02, OI-04, OI-05)
Answer each against a real tenant, then update the code or settings noted.

- [ ] **Launching with `alt_targets`:** how is the run recorded in scan history, and what happens if the definition is already
      running? (OI-01) The app avoids relaunching a busy definition.
- [ ] **`latest-status` right after a launch:** does it briefly show the *previous* run's final status? The app ignores a
      terminal status until it has seen the run active or `STATUS_GRACE_SECONDS` (default 120) have passed. Tune that value.
- [ ] **Export filters:** do `last_found` and `scan_uuid` behave as assumed for informational plugins (19506 etc.), and does the
      baseline export (`last_found` floor of 1000000000) return findings older than 30 days? Does `cidr_range` accept `/32`?
      (OI-02) The app filters by IP on its side, so this is an optimisation, not a blocker.
- [ ] **Does an export's `scan.uuid` equal the `scan_uuid` returned by launch?** The app relies on this for RES-04.
- [ ] **Limits:** the documented rate-limit and concurrent-export pages could not be read during research. Confirm the real
      numbers, then set `export_concurrency` (Queue & settings, max 4), `TENABLE_MAX_ATTEMPTS`, `TENABLE_BACKOFF_MS`, and
      check whether `Retry-After` is sent (the app honours it if it is). (OI-05)
- [ ] **Active-scan limit:** confirm which statuses count toward the 25-scan container limit and by licence/scanner group
      (OI-04). Set `queue_threshold` below it (max 24) and below what leaves room for VM's own scheduled scans.
- [ ] **Force-stop:** confirm the exact path for stopping scans that are `stopping`/`publishing`. Paused scans cannot be
      stopped with `/stop` and still occupy scanner capacity.
- [ ] **Reconcile after a crash** uses `creation_date` / `last_modification_date` from `GET /scans`. Confirm their meaning
      against a live scan.
- [ ] **Duplicate assets** (DHCP, NAT, cloned hosts): confirm how Tenable reports them so the "ambiguous asset" result
      (RES-08) fires correctly.
- [ ] **Plugin feed version** for the PDF (FR-25): confirm it appears in the scan-information output, or that the scanner's
      `loaded_plugin_set` is an acceptable substitute.

### 2.7 Capacity model (CAP-06) before go-live
- [ ] Validate against licence limits, scanner-group limits and VM's own scheduled scan load, so portal scans never push
      VM's scans out. Set `queue_threshold`, `per_user_running`, `batch_target_limit` accordingly.
- [ ] Add **blackout windows** for periods VM needs the scanners (Target policy page).
- [ ] Confirm scanner source IPs are on the EDR/IDS allow list and that the SOC can match portal scans to job IDs in the
      SIEM (SEC-17).

### 2.8 Prove it
- [ ] **AC-01:** submit a permitted host with a real profile; receive the email; the report shows Fixed / Still open /
      Not affected / Not assessed correctly (test with a known-fixed and a known-vulnerable lab host).
- [ ] **AC-02:** with scans already running near the threshold, a new job stays queued and starts automatically.
- [ ] **AC-04 / AC-09:** an unreachable host and a failed-credential host show *Not assessed*, never *Fixed*.
- [ ] **AC-10:** force repeated 429s (or block the endpoint); the queue pauses and the platform admin is alerted.
- [ ] **AC-12:** restart the service while a scan is running; the job resumes tracking and the scan is not relaunched.
- [ ] Kill switch stops a live scan and pauses the queue.
- [ ] Every Tenable call in the audit log traces to a job or a named system activity; no calls outside the allow list.

---

## 3. Also required to go live (not Okta or Tenable)

- [ ] **Email relay.** Set `SMTP_HOST` (+ `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`/`SMTP_PASS`, `MAIL_FROM`) and
      `ADMIN_ALERT_EMAIL`. Until then emails only go to the `outbox` table.
- [ ] **SIEM.** Set `SIEM_URL` / `SIEM_TOKEN` (or ship `data/logs/audit.jsonl` with your forwarder). Create the alert rules in
      LOG-02: repeated rejections, unusual volume, service-account activity not tied to a job, queue paused.
- [ ] **TLS.** Terminate at a proxy (set `TRUST_PROXY`) or provide `TLS_CERT_FILE` / `TLS_KEY_FILE`; TLS 1.2+ only (SEC-07).
- [ ] **Database.** SQLite is fine for one instance. Plan backups / replication for RPO 15 min, RTO 4 business hours
      (NFR-05), or move to a managed database. Set retention per the records policy, 12 to 24 months (LOG-03).
- [ ] **Metrics.** Scrape `/metrics` (set `METRICS_TOKEN`) and create alerts for queue depth, wait time, failure rate and
      Tenable error rate (NFR-06).
- [ ] **Assurance.** OWASP ASVS Level 2 review and an independent penetration test before production (SEC-10); WCAG 2.1 AA
      check (NFR-08).

---

## 4. End-to-end smoke test (run in the test environment, then once in production)

1. [ ] Alice (requester, from Okta) signs in with MFA and sees *New scan* and *Jobs* only.
2. [ ] She submits one known-vulnerable and one known-fixed lab host with a real profile.
3. [ ] The job queues, a Tenable scan starts, the status refreshes, the job completes and an email arrives with counts only.
4. [ ] The report shows the right result for each host; the PDF has the scan ID, history ID, feed version, timestamps and a
       matching integrity hash.
5. [ ] A second requester cannot open the job; the attempt is logged.
6. [ ] An approver can see all jobs and stop a running scan; an admin can pause the queue but cannot open the report.
7. [ ] The SIEM received sign-in, submission, launch, status-change and report-view events with CID, job ID and Tenable scan ID.
8. [ ] Rotate the Tenable key through the app; the next job still runs.

When all boxes in sections 1, 2 and 4 are ticked, the app is wired to Okta and Tenable. Section 3 and the open decisions in
section 0 gate production go-live.
