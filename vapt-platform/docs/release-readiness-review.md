# VAP release-readiness review

Date: 2026-12-07. Reviewed code: `main` at 3a91216 (the version running in production).
Scope: backend (auth, RBAC, scanners, findings, reports, integrations, agent API), React UI, Windows agent, Docker/nginx setup, and the live production configuration (read-only checks).
Method: code reading, targeted tests in the local API container, and read-only checks on the production host. Nothing was changed or deployed.

Severity scale: **Critical** = exploitable account or system compromise. **High** = serious security or trust gap that a customer's security team would flag. **Medium** = fix in this version if possible. **Low** = cleanup.

---

## 0. Status after the fix branch (2026-12-07, not deployed)

All review items and the "next" and "later" features below are implemented on branch
`claude/festive-morse-939b2b` with unit tests (backend suite: 232 tests, all passing in a clean
Python 3.11 container). Nothing has been deployed. Sections 1–7 are the original review, kept for
reference.

| Item | Status | Where |
|---|---|---|
| C1 LDAP any password | Fixed: re-bind on every sign-in, escaped filter, settings from env | `24248c4` |
| H1 SSO takeover | Fixed: identities by (provider, sub), verified e-mail, browser-bound state/nonce/PKCE | `24248c4` |
| H2 PDF markup | Fixed: scanner text reduced to escaped plain text | `66b0343` |
| H3 Scope and attribution | Fixed: scope module with deny list and enforcement; every launch attributed and audited | `9f47b07` |
| H4 Agent install chain | Fixed in code: HTTPS + SHA-256 check, DPAPI key storage. **Rebuild and sign the agent exe** | `e4fbf72` |
| H5 HTTPS | Fixed: TLS listener, HSTS, API on localhost only | `e4fbf72` |
| H6 Policies | Fixed: MFA/SSO requirements enforced at sign-in, enrolment screens, re-auth to disable MFA | `24248c4`, `791de79` |
| M1 Rate limiting | Fixed: per-IP throttling with progressive delay | `24248c4` |
| M2 Secrets | Fixed: hashed e-mail codes and enrolment tokens, constant-time compares, SSO secret and connector tokens encrypted (`DATA_ENCRYPTION_KEY`) | `24248c4`, `66b0343`, `5f380e4` |
| M3 Welcome password | Fixed: one-time set-up links, forced change for temporary passwords | `24248c4`, `791de79` |
| M4 Finding workflow | Fixed: validated states, risk acceptance with approver/expiry, comments | `7febda9`, `791de79` |
| M5 Pause / concurrency | Fixed: engines paused; per-node concurrency limit with a durable queue | `9f47b07`, `8475e37` |
| M6 Scope policies / tenancy | Fixed: multi-tenancy enforced in the ORM for every tenant-owned table | `352d11c` |
| M7 Headers | Fixed: strict CSP, frame, nosniff, referrer and permissions policies; `server_tokens off` | `e4fbf72` |
| M8 Operations | Fixed: non-root API, `ENV=production`, nightly `pg_dump` with rotation and disk warning | `e4fbf72` |
| M9 Build hygiene | Fixed: images pinned by digest, `npm ci`, CI workflow, failing test fixed. Alembic still to adopt | `e4fbf72`, this commit |
| M10 Scale | Partly fixed: durable worker queue, streamed mobile uploads, filtered/paged findings API. The ~30 dashboard summaries still load findings into memory (see below) | `8475e37`, this commit |
| Low items | Fixed: dead code removed, download-link endpoint removed (it bypassed tenant filtering), access-code default refused, ipify optional (`PUBLIC_IP`, `PUBLIC_IP_LOOKUP=off`), DevSecOps de-duplication/severity validation/SARIF/pass-fail gate, `/scans/jobs` removed, Elasticsearch on localhost. `passlib` remains | `9f47b07`, `e4fbf72`, this commit |
| Found in the local smoke test | Fixed: the DevSecOps ingest endpoint was mounted behind user sign-in (also on `main`), so CI jobs with only the hook secret got 401. It now has its own router, and a test runs it through the real app. Also fixed: a page opened while the API restarted signed the user out (any failed `/auth/me` dropped the token), and expiry dates were stored as 23:59 UTC (shown as the next morning east of UTC) | `3fab1f6`, `cf7cbda` |
| Next version | Done: authenticated scanning, scope module, Jira/ServiceNow, risk acceptance and comments, schedules UI, worker queue, delta reports | `543e033`, `9f47b07`, `5f380e4`, `7febda9`, `8475e37`, `791de79` |
| Later | Done: multi-tenancy, distributed scanner nodes, SIEM (Splunk HEC, syslog/CEF), EASM, compliance packs, plugin SDK | `352d11c`, `8475e37`, `5f380e4`, `791de79` |

**Still open or to know before release**

- Release steps: rotate the agent key in the tracked `backend/bin/config.json`, then rebuild and
  sign the Windows agent. Follow the upgrade steps in `docs/operations.md`: back up, add the new
  `.env` settings, full image rebuild, copy the data volume.
- Scale: the dashboards, posture, threat-intel and report summaries still read every finding into
  memory. This is fine at today's volume. Move them to SQL aggregation before a tenant reaches
  ~100k findings.
- Schema changes still use startup `ALTER TABLE` (`services/bootstrap.py`). Adopt Alembic before
  the next schema change.
- Remote scanner nodes connect to the database directly. Run them over a VPN or SSH tunnel, never
  with Postgres exposed to the internet.
- Product limits:
  - Report branding is platform-wide, not per organisation.
  - Endpoint-agent data and DevSecOps hooks belong to the operator organisation.
  - Group names are unique across organisations.
  - Plugin findings are not re-created when a scan's findings are re-ingested.
  - `passlib` is unmaintained; it works with the pinned `bcrypt`, but plan a move.
  - Without the trailing slash, FastAPI's redirect for a collection path such as `/api/schedules` drops the `/api` prefix and switches to `http://`. The UI always sends the slash; API clients must too.
  - `docker compose down -v` would also try to delete the shared Greenbone socket volume, which the compose file names. Remove volumes individually instead.
  - DevSecOps findings recorded before this change have no fingerprint. They are not matched by
    later runs, so resolve them by hand once.

---

## 1. Summary

The scanning core is strong and above average for a young product. It has a multi-engine pipeline (OpenVAS, ZAP, Nuclei, Katana, Dalfox, sqlmap, testssl, MobSF, Nmap) that confirms findings before reporting them, polite pacing, de-duplication and correlation, KEV/EPSS enrichment, local LLM remediation (data stays on-premises), API keys with role capping, audit logs, account lockout and readable e-mails.

Before calling this version finished, fix the **identity layer** (LDAP, SSO and MFA enforcement), **report generation** and **transport security**. These are the issues a buyer's security review finds first. The biggest product gaps against commercial tools are **authenticated scanning**, **scan-scope control**, **ticketing/SIEM integrations** and **multi-tenancy**.

| Priority | Count | Theme |
|---|---|---|
| Critical | 1 | LDAP login accepts any password |
| High | 5 | SSO takeover, no scan scope, agent supply chain, no HTTPS, policies not enforced |
| Medium | 11 | PDF markup injection, rate limiting, secrets at rest, finding workflow, pause/cancel, tenancy, headers, ops, scale |
| Low | 8 | Dead code, small hardening items |

---

## 2. Must fix before release

### C1. LDAP users can sign in with any password (Critical, currently latent)
- `backend/app/routers/auth.py:170`: `if user.password_hash != "LDAP" and not verify_password(...)`. Once an LDAP user exists in the database, later logins **skip password verification entirely**.
- It is latent today only because LDAP has never worked here. The server is hard-coded to the placeholder `ldap://dc01.company.local` (`backend/app/config/ldap.py:1`), and no LDAP users exist locally or in production (checked).
- Related issues:
  - The LDAP search filter is built without escaping (`ldap_auth.py:38`, LDAP injection).
  - The UPN suffix is hard-coded to `@company.local` (`ldap_auth.py:23`).
  - Unknown usernames trigger a directory bind on every attempt, which is a timing-based way to enumerate usernames.
- **Fix:** re-bind against LDAP on every login for directory users. Escape the filter with `ldap3.utils.conv.escape_filter_chars`. Move the server, base DN, UPN suffix and group mappings to environment/admin settings. Until LDAP is configured, disable the LDAP fallback completely.

### H1. SSO can take over local accounts, including `admin` (High, latent until an SSO provider is enabled)
- `auth.py:103` `_upsert_sso_user` matches an existing user by **email OR username**. An IdP account whose `preferred_username` is `admin` signs in as the local administrator.
- Other SSO problems:
  - The IdP's `email_verified` claim is not checked.
  - A fallback e-mail is built from the authorization code.
  - The `state` value is not bound to the browser (no nonce or cookie, no PKCE), so login CSRF is possible.
  - The callback does not check `is_active` or MFA.
- **Fix:** link SSO identities by `(provider_id, sub)` in their own table. Never match local accounts by username. Require `email_verified`. Add a nonce/PKCE bound to the browser, and check `is_active`.

### H2. Scanned-site content is injected into PDF report markup (High → corrected to Medium)
- `backend/app/services/reporting.py:463` `_table_cell` passed finding titles, remediation and evidence (text that comes from the scanned target) to ReportLab `Paragraph` **without escaping**.
- **Correction (verified after the first draft):** ReportLab does **not** fetch remote URLs in this configuration (`trustedHosts=None` blocks URL reads; a local test listener received no request). The first draft wrongly called this SSRF.
- The real impact: a hostile scanned site can inject links (`<a href>`) and formatting into client-facing PDF reports, or make PDF export fail for everyone (an `<img>` tag raises an error). `report_studio.py` already escaped correctly; only the legacy `reporting.py` path was affected.
- **Fix:** reduce scanner text to plain text and escape it everywhere it reaches `Paragraph` in `reporting.py`, with a test that renders a finding containing `<img>`, `<a>`, `<font>` and `&` markup.

### H3. No scan scope or authorization control, and scans are not attributed (High)
- Any analyst can scan any IP or URL, including third-party sites and the platform's own internal services: `db`, `redis`, the ZAP API, `ollama`, `gvmd`, cloud metadata `169.254.169.254`, and the API itself.
- Network, web and mobile scans store `triggered_by=None` (`backend/app/routers/scan.py:104, 133, 175`), so there is **no record of who launched a scan**. For a VAPT tool this is a legal-accountability gap: proof of authorization is the first thing asked after an incident.
- **Fix (this version):**
  - Record `triggered_by` and an audit entry for every scan.
  - Block internal Docker networks, loopback, link-local and metadata ranges unless an admin allows them.
- **Fix (next version):** an "Authorized targets / engagement scope" list (CIDRs, domains, owner, expiry) that scans must match, with optional approval for out-of-scope targets.

### H4. The agent install chain can be hijacked (High)
- The generated GPO/Intune script (`backend/app/routers/agent.py:514`) downloads `vap-agent.exe` over **plain HTTP** and installs it as a Windows service. The script checks neither a hash nor a signature, and the binary is not code-signed (`agent/build_agent.cmd` only documents signing).
- Anyone on the network path can replace the binary and gain SYSTEM on every enrolled endpoint.
- The agent's key is readable by any local user: it is stored in `HKLM\SOFTWARE\VAP\Agent` and in `config.json` next to the exe, with default ACLs (`agent/internal/client/client.go:104-123`).
- **Fix:**
  - Serve the agent over HTTPS only.
  - Authenticode-sign the exe.
  - Put the SHA-256 in the script and verify it before installing.
  - Store the key with DPAPI (machine scope) or restrict ACLs to SYSTEM/Administrators.

### H5. No HTTPS in production (High)
- The console is `http://192.168.10.25:18080`. Passwords, JWTs, API keys, agent keys and finding data all cross the LAN in clear text.
- The API is also published directly on `0.0.0.0:8000`, which bypasses nginx.
- **Fix:**
  - Terminate TLS at nginx (internal CA or a real certificate) and redirect HTTP to HTTPS.
  - Add HSTS.
  - Remove the `8000:8000` mapping, or bind it to `127.0.0.1`.
  - Update `FRONTEND_BASE_URL` so e-mail links use https.

### H6. Security policies the UI offers are not enforced (High)
- The admin **"MFA required"** and **"SSO required"** switches are saved and shown, but login never checks them (`auth.py:151-247`, `grep mfa_required` shows display use only). Customers will assume they are protected when they are not.
- There is **no page where a user can enroll MFA**. `/auth/mfa/setup`, `/auth/mfa/verify` and `/auth/mfa/setup-email` exist, but the UI never calls them.
- `/auth/mfa/disable` (`auth.py:350`) needs no password or OTP, so a stolen session can switch MFA off.
- `/auth/login` does not check `is_active`. A deactivated user still gets a token and an `auth.login` audit entry; the token then fails on the next request.
- **Fix:**
  - Enforce both policies at login: force MFA enrollment on first sign-in when it is required, and block local login when SSO is required (keep a break-glass admin).
  - Add an "Account security" page for MFA enrollment.
  - Require the current password or an OTP to disable MFA.
  - Reject inactive users at login.

---

## 3. Medium

| # | Issue | Where | Fix |
|---|---|---|---|
| M1 | Lockout is per account only. An attacker can lock `admin` out (5 tries, 15 min) and spray passwords across users without limit. | `security.py:138` | Per-IP rate limit (nginx `limit_req` on `/api/auth/login`, or slowapi) plus a progressive delay. |
| M2 | Secrets in plaintext or compared non-constant-time: e-mail MFA code stored in clear and compared with `==` (`auth.py:207`); DevSecOps hook secret compared with `==` (`platform.py:64`); agent enrollment tokens stored in clear; SSO `client_secret` stored in clear. | several | Hash codes/tokens (sha256 + `hmac.compare_digest`); encrypt `client_secret` with a key from env (Fernet). |
| M3 | The welcome e-mail contains the temporary password, and there is no forced change at first sign-in. | `mail.py` welcome, `auth.py:147` | Send a one-time "set your password" link (expiring token) instead, or set `must_change_password`. |
| M4 | Finding `status` and `severity` accept any string. There is no "risk accepted" state with justification, approver and expiry, and no comments or history thread on a finding. | `schemas/finding.py:50`, `routers/finding.py:270` | Use enums for status/severity. Add a `risk_accepted` state that requires a reason and expiry date and auto-reopens when it expires. Add finding comments. |
| M5 | Pause is "soft": OpenVAS and ZAP keep scanning while the UI says paused, because no engine pause/stop call is made (`orchestrator.py:1350`). There is no global limit on concurrent scans; each scan starts thread pools of up to 64–80 workers. | `orchestrator.py`, `network_assessment.py:691,808` | Call ZAP `ascan/pause` / `spider/stop` and OpenVAS `stop_task`/`resume_task`. Add `MAX_CONCURRENT_SCANS` with a queue. |
| M6 | Group "finding scope" policies are stored but returned as `enforced: False` (`iam.py:489`), so every viewer sees every finding. `tenant_id` columns exist but nothing filters on them. | `iam.py`, models | Either enforce scope in finding/asset/report queries or hide the feature until it works. |
| M7 | No security headers on the UI: no CSP, X-Frame-Options, X-Content-Type-Options or Referrer-Policy, and nginx shows its version. The JWT lives in `localStorage`, so without a CSP any XSS means token theft. | `frontend/vapt-ui/nginx.conf` | Add the headers and `server_tokens off`. Use a strict CSP (`default-src 'self'`). |
| M8 | Operations: the API container runs as root (uid 0). `ENV` is unset in production (falls back to "development"). There are **no scheduled database backups** (only manual ones in `~/vapt-backups`), and the production disk is **84% full** (7.4 GB free). | prod host, `backend/Dockerfile` | Non-root `USER`, `ENV=production`, a nightly `pg_dump` cron with rotation, disk monitoring and clean-up of old images and scan artifacts. |
| M9 | Build/release hygiene: unpinned images (`mailpit:latest`, `mobsf:latest`, `zap:stable`), `npm install` instead of `npm ci`, no CI pipeline (no `.github/workflows`), one failing unit test (`test_infer_company_name_prefers_live_company_lookup`), schema changes made by `ALTER TABLE` at startup instead of migrations. | compose, Dockerfiles | Pin image digests. CI that runs the unit tests and builds images on every PR. Fix or remove the failing test. Adopt Alembic before the next schema change. |
| M10 | Scale and robustness: 27 code paths load **all** findings into memory (`db.query(Finding).all()`) for reports, dashboards and attack paths. Scans run as threads inside the API process, so an API restart interrupts them (Redis is deployed but unused). Mobile uploads are read fully into memory before the size check (`scan.py:155`). | several | Paginate and aggregate in SQL. Move scans to a worker queue (RQ/Celery on the existing Redis). Stream uploads to disk with a size cap. |

---

## 4. Low / cleanup

- `routers/risk.py` and `routers/nmap.py` are never mounted (dead code). `pages/Admin.jsx` (504 lines) is imported but never routed.
- The report "download link" endpoint (`reports.py:142`) returns a URL that still needs a bearer token, so it cannot be opened as a link. Remove it or exempt the token-checked route.
- The "access code" CAPTCHA is one static shared value (`CAPTCHA_BYPASS_TOKEN`, default `vapt-human`). It is not a real bot check.
- The web pipeline calls `https://api.ipify.org` to learn its public IP (`web_pipeline.py:122`), which tells a third party when scans run. Make it optional.
- DevSecOps ingest does not de-duplicate between pipeline runs, does not validate severities, and returns no pass/fail gate.
- The legacy `/scans/jobs` API duplicates `/scans`.
- `passlib` is unmaintained (works with the pinned `bcrypt==4.0.1`). Plan a move to `bcrypt`/`argon2-cffi` directly.
- If the `extended` compose profile is ever enabled, Elasticsearch runs with security disabled and is published on `0.0.0.0:9200`.

---

## 5. Feature completeness against the spec (FR-001 … FR-030)

| FR | Requirement | Status | Notes |
|---|---|---|---|
| 001 | IP/FQDN input with strict validation | Done | `validate_network_target`, /24 cap |
| 002 | Start / pause / resume / cancel | Partial | Pause does not pause the engines (M5) |
| 003 | Asset discovery & inventory | Done | |
| 004 | CVE mapping & severity | Done | |
| 005 | Web scanning (XSS, SQLi, CSRF, auth) | Partial | Strong unauthenticated pipeline; **no authenticated web scanning** |
| 006 | Mobile static analysis | Done | MobSF |
| 007 | Shadow IT via DNS logs, traffic, Google Workspace / M365 | Partial | Agent-based only; no DNS-log or SaaS connectors |
| 008 | Misconfigurations incl. default creds, cloud settings | Partial | TLS/ports/headers done; no cloud-account checks |
| 009 | Unauthorized software via agents | Done | Windows only |
| 010 | Customizable dashboard widgets | Partial | Rich but fixed dashboards |
| 011 | OWASP Top 10 & AI recommendations | Done | |
| 012 | Threat intel (CVE, MITRE, KEV, Exploit-DB) | Done | KEV + EPSS |
| 013 | Role-based access | Done | Group scope policies not enforced (M6) |
| 014 | Password, MFA, SSO | Partial | No MFA enrollment UI, policies not enforced (H6), SSO/LDAP flaws (C1, H1) |
| 015 | Scheduling, e-mail/webhook alerts, CI/CD | Partial | **Schedules have a backend but no UI**; alerts done |
| 016 | Public API & plugin system | Partial | API keys done (UI panel in progress); plugin registry stores records but nothing runs them |
| 017 | PDF / CSV / JSON reports with compliance mapping | Done | Fix H2 |
| 018 | Risk scoring beyond CVSS | Done | |
| 019 | Remediation workflow (assign, status, SLA, integrations) | Partial | Assign/SLA/e-mail done; no ticketing, comments or risk acceptance |
| 020 | Patch validation by re-scan | Done | On demand per finding |
| 021 | External attack surface (subdomains, IPs) | Missing | No subdomain/CT-log/ASN discovery |
| 022 | Attack-path analysis with visualization | Partial | Top-2 findings per target, not a real graph; no UI |
| 023 | Continuous monitoring, event-based scanning | Partial | Monitoring rules exist; no event-triggered scans |
| 024 | SIEM & log correlation | Missing | |
| 025 | DevSecOps CI/CD & SAST | Partial | Ingest hook only; no SARIF or quality gate |
| 026 | Custom plugins & false-positive management | Partial | FP rules done; plugins missing |
| 027 | Multi-tenant with data isolation | Missing | `tenant_id` columns unused |
| 028 | Distributed scanning with load balancing | Missing | Single process |
| 029 | Compliance automation with templates | Partial | API only, no UI |
| 030 | SIEM, EDR, cloud, ticketing integrations | Missing | |

Backend features with no UI yet: MFA self-enrollment, scheduled scans, API keys (in progress), plugins, attack paths, compliance summary, incidents, monitoring events, own-session list.

---

## 6. What commercial tools have that VAP lacks (competitiveness)

Ordered by buyer impact (compared with Tenable/Nessus, Qualys, Rapid7, Invicti/Burp Enterprise, DefectDojo):

1. **Authenticated scanning.** A credential vault (SSH, SMB/WinRM, SNMP) passed to OpenVAS through GMP `create_credential`, plus authenticated web scans (ZAP contexts/users, login sequence, session headers). This is the single largest detection-depth gap.
2. **Scope & rules of engagement.** Authorized targets, scan windows and blackout periods, approvals, and a signed audit trail (see H3).
3. **Ticketing and chat.** Jira and ServiceNow with two-way status sync; Microsoft Teams and Slack notifications.
4. **SIEM export.** Syslog/CEF, Splunk HEC, Microsoft Sentinel.
5. **Finding lifecycle.** Risk acceptance with approver and expiry, comments, evidence attachments, retest history, and a per-finding timeline.
6. **Asset context.** Tags, owners, business units, dynamic asset groups, and per-business-unit or per-tenant separation.
7. **Distributed scanner nodes** for remote sites, pulling jobs from a central queue.
8. **CI/CD.** SARIF import/export, a pass/fail gate API and a ready-made GitHub/GitLab job.
9. **External attack surface.** Subdomain enumeration, certificate-transparency monitoring and ASN/IP-range discovery.
10. **Reporting.** Scheduled report delivery and delta reports (new / fixed / still open since the last scan).
11. **Compliance packs** with evidence: PCI DSS 4.0, ISO 27001:2022, CIS Benchmarks, NIST 800-53.
12. **Enterprise platform basics.** HTTPS by default, backups, HA, migrations-based upgrades, audit-log export, signed releases/SBOM.

---

## 7. Recommended plan

**Finish this version (security-blocking, mostly small changes):**
1. C1, H1 and H2 (now Medium) code fixes, each with unit tests.
2. H6: enforce MFA/SSO policy, add the MFA enrollment page, re-auth to disable MFA, `is_active` check at login.
3. H3 (part 1): record `triggered_by` plus an audit entry for every scan; block internal and metadata ranges.
4. H5 and M7: HTTPS and security headers on nginx; stop publishing port 8000.
5. M1 login rate limiting, M4 status/severity enums, M8 backups cron and `ENV=production`, non-root API user.
6. H4: HTTPS download and SHA-256 check in the agent installer (signing when a certificate is available).
7. Remove dead code; fix the failing test; add a CI workflow that runs the tests.

**Next version (competitiveness):** authenticated scanning, the scope/engagement module, Jira/ServiceNow, a risk-acceptance workflow and comments, a schedules UI, a worker queue for scans, and delta reports.

**Later:** multi-tenancy, distributed scanners, SIEM connectors, EASM, compliance packs, and a plugin SDK.
