# VAP operations guide

## HTTPS

nginx (the `frontend` service) serves the console on HTTPS, port `FRONTEND_TLS_PORT` (default 18443).
Plain HTTP on `FRONTEND_PORT` (default 18080) redirects to it.

- **Certificate.** On first start nginx creates a self-signed certificate for the names in
  `TLS_HOSTNAMES` (comma separated, e.g. `192.168.10.25,vap.corp.example`). It is regenerated when
  that list changes. Browsers warn about a self-signed certificate until you trust it.
- **Your own certificate** (internal CA or public): copy `tls.crt` (full chain) and `tls.key` into
  the `vap_tls` volume and restart the frontend:

  ```sh
  docker compose cp tls.crt frontend:/etc/nginx/certs/tls.crt
  docker compose cp tls.key frontend:/etc/nginx/certs/tls.key
  docker compose exec frontend rm -f /etc/nginx/certs/.vap-self-signed
  docker compose restart frontend api
  ```

- Set `FRONTEND_BASE_URL` to the `https://` address so e-mail links use it.
- The API listens on `127.0.0.1:API_PORT` only. Users and agents go through nginx.
- `FRONTEND_HTTP_MODE=serve` keeps serving the console on HTTP. Use it only behind another
  TLS-terminating proxy.
- Security headers on every response: HSTS (HTTPS only), a strict CSP, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy and Permissions-Policy. `server_tokens` is off.
- Sign-in endpoints are rate limited by nginx: 10 requests a minute per address on
  `/api/auth/login`, 60 a minute on the other `/api/auth/` endpoints. The API also throttles per
  address and per account.

## Windows agents

The GPO/Intune script (Agents → installer script) does four things:

1. Downloads `vap-agent.exe` and refuses to install it unless its SHA-256 matches the hash the
   server put in the script.
2. Pins the console's TLS certificate by fingerprint. Endpoints therefore accept a self-signed
   certificate, but only this one.
3. Restricts the install folder to SYSTEM and Administrators.
4. Enrolls the agent and installs the service.

The agent stores its key DPAPI-encrypted, in a registry key and `config.json` that only SYSTEM and
Administrators can open. Agents from before this change are migrated on their next start.

- **Rebuild the agent** after pulling these changes: run `agent\build_agent.cmd`.
- **Sign it** with your code-signing certificate (`signtool sign /fd SHA256 /tr <timestamp URL>`).
  The script reports the signature, but it relies on the hash, so an unsigned build still installs.
- `AGENT_HTTP=on` (the default) keeps `/api/agent/checkin` and `/api/agent/enroll` reachable over
  HTTP, so agents enrolled before HTTPS keep reporting.
- Once every agent has been reinstalled with an `https://` script, set `AGENT_HTTP=off`.

## Backups

The `backup` service writes a `pg_dump -Fc` dump to `BACKUP_DIR` (default `./backups`).

- It runs every day at `BACKUP_HOUR_UTC`, and once at start-up if the newest dump is more than a
  day old.
- Dumps older than `BACKUP_KEEP_DAYS` are deleted.
- When the disk is more than 85% full, it logs a warning.

- Manual backup: `docker compose exec backup sh /ops/backup-loop.sh --once`
- Restore (replaces the current database): `./ops/restore.sh backups/vapt-YYYYMMDD-HHMMSS.dump`

Copy the dumps off the server, together with `.env`. Stored secrets (SSO client secrets, scan
credentials, connector tokens) are encrypted with `DATA_ENCRYPTION_KEY` (or with a key derived
from `JWT_SECRET`), so the dumps cannot be used without it.

## Scan queue and scanner nodes

Every scan goes into a queue in the database. Scanner nodes take scans from the queue and run them.
A node runs at most `SCANNER_MAX_CONCURRENT` scans at a time (default 3). Scans start in priority
order, then oldest first. Under Scanners, analysts can raise or lower a waiting scan's priority.

- By default the API process is a scanner node too (`SCANNER_MODE=embedded`). Small installations
  need nothing else.
- To add capacity, start dedicated nodes: `docker compose --profile scanners up -d --scale
  scanner=2`. To leave all scanning to the dedicated nodes, set `SCANNER_MODE=off` on the API.
- A scan with a node label (for example a scan of a segmented network) runs only on a node whose
  `SCANNER_LABELS` contains that label. A node with `SCANNER_ONLY_LABELED=true` takes only labeled
  scans. If no online node can take a waiting scan, the Scanners page shows why.
- A node that stops normally hands its scans back to the queue at once. If a node dies, another
  node takes its scans over after `SCAN_LEASE_SECONDS` (default 120 seconds). A scan is retried at
  most `SCAN_MAX_ATTEMPTS` times (default 3). A scan that last started more than
  `RESUME_MAX_AGE_HOURS` ago (default 6) is not resumed. A scan that waited more than
  `SCAN_QUEUE_MAX_WAIT_HOURS` (default 24) without starting is failed.
- Before a node starts a scan, it checks the target against the authorized scan scope again,
  because the scope may have changed while the scan waited.
- To stop a node from taking new scans, drain it. It finishes the scans it is running.

A node at another site runs the same image with `python -m app.scanner_node`. It needs the same
`.env` secrets (`DATA_ENCRYPTION_KEY`, or else the same `JWT_SECRET`). It also needs a
`DATABASE_URL` that reaches this database. Never publish Postgres on the internet: connect the
node through a VPN (for example WireGuard) or an SSH tunnel. Use a strong database password and
`sslmode=require`. Scanner nodes are trusted parts of the platform, because they read and write
the database directly.

## Connectors (tickets and SIEM)

Administrators add connectors under Connectors. Tokens and passwords are encrypted with
`DATA_ENCRYPTION_KEY` and never shown again.

- **Jira**: the site address, the project key and the issue type. For Jira Cloud, enter the
  account e-mail and an API token. For Jira Server or Data Center, leave the e-mail empty and
  enter a personal access token.
- **ServiceNow**: the instance address, the table (`incident` by default), the user and the
  password. The account needs create and read rights on the table.
- **Splunk HEC**: the collector address (for example `https://splunk:8088`) and the HEC token.
  The index and sourcetype are optional.
- **Syslog**: host, port and protocol (UDP, TCP or TLS). The payload is CEF or JSON, in RFC 5424
  framing. For TLS with a private CA, paste the CA certificate.

Analysts open tickets from a finding, one at a time or in bulk. The platform checks ticket
status every 15 minutes (`TICKET_SYNC_SECONDS`). If "closing the ticket resolves the finding"
is on, a done ticket marks the finding resolved, and the next scan verifies the fix.

The SIEM connectors receive four kinds of events: new findings, status changes, finished scans
and audit-log entries. Each connector can filter by event kind and by minimum severity. If the
SIEM is down, events wait and are retried. Each connector keeps up to 5,000 waiting events.
After a longer outage, use **Backfill** to re-send findings from a past date (at most 90 days).

Delta reports compare two scans of the same target: Reports, then Delta. The baseline is the
previous completed scan, or one you pick. The report lists new findings, fixed findings, findings
still open and severity changes, as JSON, CSV or PDF.

## IDS and firewall alerts (attack map)

The attack map's **Attacks aimed at <country>** table (click a country) lists real attacks on your
own addresses only when a sensor on your network reports them. Send Suricata alerts and pfSense
firewall blocks to:

```
POST https://<console>/api/operations/monitoring/alerts[?sensor=<name>]
X-API-Key: vapt_...
```

**Key.** Use an API key with the `analyst` scope. As an administrator, create one with
`POST /api/platform/api-keys` and the body `{"name": "pfsense forwarder", "role_scope": "analyst"}`.
The secret is shown once. The key can send alerts and read data. It cannot manage accounts or keys.

**What the body can be.** A JSON array, one JSON object, `{"sensor": "...", "alerts": [...]}`, or
one JSON object per line (NDJSON). It may be gzip-compressed (`Content-Encoding: gzip`). Each item
is one of these:

- A **Suricata EVE** record. Only `event_type` `alert` (or `drop` with an alert) is kept. Flow,
  DNS and other records are skipped. The record is stored as sent, without the raw packet and
  payload bytes. Its `timestamp` becomes the alert time, and its `host` becomes the sensor name.
  An EVE record inside a syslog `message` is also read.
- A **pfSense filterlog** entry: the raw syslog line, or a record whose `message` is the CSV
  (`appname`/`program`/`ident` = `filterlog`). Only blocked inbound packets from public addresses
  are kept. Passed packets, outbound blocks and blocks of local clients are skipped. Repeats of the
  same connection in one batch become one row with a count.
- Any **other JSON alert** with a source IP (`src_ip`/`source_ip`/`srcip`), a destination
  (`dest_ip`/`destination_ip`/`dstip`, or a host name) and a `signature` or `attack_type`.

The reply counts what was stored, merged, dropped as a duplicate (the same record within an hour,
such as a forwarder retry) and skipped, with the reason for each skip.

**What happens to them.** Ingested alerts open no incident and queue no scan; an IDS produces far
too many for that. Use `POST /api/operations/monitoring/events` for single events that should
trigger event rules. The attack table places each alert by its destination: a public address by
geolocation, a private one in this console's own country. Alerts from your network out to the
internet, such as a malware call-home, are not counted as attacks on the internet address's country.

**Limits** (environment variables, per API process):

| Variable | Default | |
|---|---|---|
| `ALERT_INGEST_MAX_BYTES` | 10485760 | Request body, also after decompression (413 above it) |
| `ALERT_INGEST_MAX_RECORDS` | 5000 | Alerts per request (413) |
| `ALERT_INGEST_RECORDS_PER_MINUTE` | 30000 | Per API key or user (429 with `Retry-After`) |
| `ALERT_RETENTION_DAYS` | 365 | Older ingested alerts are deleted (hourly) |
| `ALERT_MAX_ROWS` | 1000000 | The oldest ingested alerts beyond this are deleted (hourly) |

An API key may also make at most `API_KEY_RATE_LIMIT_PER_MINUTE` (120) requests a minute, and each
request writes one audit-log entry. Batch for about a minute rather than sending every alert.

**Forwarding with Vector** (any Linux host or container that can reach the console):

```toml
# pfSense: Status > System Logs > Settings > Remote Logging: send firewall events to <vector-host>:5514.
# With the Suricata package, set its EVE output to syslog so alerts travel the same way.
[sources.pfsense]
type = "syslog"
address = "0.0.0.0:5514"
mode = "udp"

# A Suricata sensor on Linux instead: read eve.json directly.
# [sources.suricata]
# type = "file"
# include = ["/var/log/suricata/eve.json"]

[sinks.vap_console]
type = "http"
inputs = ["pfsense"]   # the console reads filterlog CSV and EVE JSON inside syslog messages itself
uri = "https://<console>/api/operations/monitoring/alerts?sensor=pfsense"
method = "post"
compression = "gzip"
encoding.codec = "json"
framing.method = "newline_delimited"
batch.timeout_secs = 60
batch.max_events = 5000
request.headers.X-API-Key = "vapt_..."
tls.ca_file = "/etc/vector/vap-console.crt"   # the console's certificate, if it is self-signed
```

Fluent Bit works too: a `syslog` input and an `http` output with `Format json_lines`, the
`X-API-Key` header and the same URI.

**Format example.** The addresses are reserved documentation addresses, not data. The console
skips any alert that uses one, so posting this example stores nothing:

```json
[
  {"timestamp": "2026-12-09T10:15:42.123456+0300", "event_type": "alert", "host": "pfsense-ids",
   "src_ip": "198.51.100.23", "src_port": 51234, "dest_ip": "203.0.113.10", "dest_port": 1433, "proto": "TCP",
   "alert": {"signature_id": 2010935, "signature": "ET SCAN Suspicious inbound to MSSQL port 1433",
             "category": "Potentially Bad Traffic", "severity": 2}},
  "<134>Dec  9 10:16:01 pfSense filterlog[4321]: 5,,,1000000103,igb0,match,block,in,4,0x0,,242,54321,0,none,6,tcp,40,198.51.100.23,203.0.113.10,49865,22,0,S,1234567,,1025,,"
]
```

## Organisations (multi-tenancy)

The installation's own organisation (`default`) is the platform operator. Its users see every
organisation's data; to work on behalf of one customer, pick it in the organisation switcher (the
API takes an `X-Tenant-ID: <slug>` header). Operator administrators add organisations under
Operations > Organisations and create each one's first administrator from Users (choose the
organisation). From then on that administrator manages the organisation's own users.

- Every scan, finding, asset, schedule, scope entry, credential, connector, ticket, EASM domain,
  group and audit entry belongs to one organisation. Users of a customer organisation only ever see
  and change their own; asking for another organisation's record answers "not found".
- Each organisation has its own scope (authorized targets). An operator scanning on a customer's
  behalf is held to that customer's scope.
- Platform-wide features stay with the operator: organisations, scope enforcement mode, sign-in
  policy, scanner nodes, plugins, DevSecOps hooks and endpoint agents.
- Suspending an organisation signs its users out at their next request. The operator organisation
  cannot be suspended.
- A SIEM connector of a customer receives only that customer's events; the operator's connectors
  receive all events.
- Sign-in names and e-mail addresses are unique across the whole installation. Report branding is
  shared by all organisations.

## External attack surface (EASM)

Under Attack surface, add a domain you are authorized to assess. Discovery finds its subdomains in
certificate-transparency logs (`EASM_CT_SOURCES`, default `crtsh,certspotter`) and, if chosen, by
guessing common names (wildcard DNS is detected and ignored). Each host is resolved, and hosts that
the scope allows are probed over HTTP and HTTPS (status, title, server). Discovery repeats every
`interval_hours` (default 24); new hosts after the first run are notified and can be added to the
asset inventory automatically. At most `EASM_MAX_HOSTS` (2000) hosts are kept per domain. Hosts
outside the scope are listed but never probed or scanned.

## Compliance packs

Reports > Compliance maps findings of the last N days (default 90) to the controls of PCI DSS 4.0,
ISO/IEC 27001:2022, NIST SP 800-53 r5, CIS Controls v8 and the OWASP Top 10 (2021). Each control is
**fail** (open findings), **accepted risk** (only risk-accepted findings), **pass** (tested, nothing
open), **not tested** (no scan covers it) or **manual** (a process control a scanner cannot check).
The score counts pass and accepted risk over all tested controls. Export as JSON, CSV or PDF. A
schedule can attach a pack so each scheduled scan produces its compliance report. A pack report is
evidence for an assessor, not a certification.

## Plugins

See `plugins/README.md`. In short: administrators add declarative HTTP checks in the console, and
Python plugins are folders in `./plugins` (mounted read-only at `/app/plugins`). A new or changed
Python plugin is registered disabled; enabling it approves that exact file (SHA-256), and dedicated
scanner nodes only run approved code. Every hook has a time limit (`PLUGIN_TIMEOUT_SECONDS`, 60) and
a failing plugin never stops a scan.

## DevSecOps pipeline gate

Create a hook under Integrations → DevSecOps (it shows the hook ID and secret once). A CI job posts
its results to `POST /api/platform/devsecops/ingest/<hook-id>` with the header `X-Hook-Token:
<secret>`, either as SARIF 2.1.0 (Semgrep, CodeQL, Trivy, Checkov, Gitleaks and most other scanners
can write it) or as `{"tool": "...", "findings": [{"title", "severity", "location", "cve_id", ...}]}`.

- Severities are normalised (SARIF levels, `security-severity` scores, CVSS numbers and common
  words such as "moderate"); unknown values count as medium and are listed in `gate.warnings`.
- Repeat runs update the same findings: one still reported keeps its record (assignment, comments,
  tickets, accepted risk); one the same tool no longer reports is resolved; one that returns is
  reopened. Different tools on one hook never resolve each other's findings.
- The answer's `gate` says whether the run passed. By default it fails on any open finding of
  severity high or above; send `"gate": {"fail_on": "critical", "new_only": true}` (or set
  `fail_on` / `gate_new_only` in the hook's metadata) to change that. Accepted risks and false
  positives never fail the gate. Reports are limited to `DEVSECOPS_MAX_REPORT_MB` (25 MB).

GitHub Actions example (secrets `VAP_URL`, `VAP_HOOK_ID`, `VAP_HOOK_TOKEN`):

```yaml
- name: Send SARIF to VAP and apply the gate
  run: |
    jq -n --slurpfile s results.sarif '{sarif: $s[0], pipeline: {repo: env.GITHUB_REPOSITORY, sha: env.GITHUB_SHA}}' > vap.json
    curl -fsS -X POST "$VAP_URL/api/platform/devsecops/ingest/$VAP_HOOK_ID"       -H "X-Hook-Token: $VAP_HOOK_TOKEN" -H "Content-Type: application/json" --data @vap.json > gate.json
    jq '.summary' gate.json
    jq -e '.gate.passed' gate.json > /dev/null
  env:
    VAP_URL: ${{ secrets.VAP_URL }}
    VAP_HOOK_ID: ${{ secrets.VAP_HOOK_ID }}
    VAP_HOOK_TOKEN: ${{ secrets.VAP_HOOK_TOKEN }}
```

## Findings API paging

`GET /api/findings/` still returns every finding (grouped) by default. API clients can filter in
the database with `status`, `severity` (both repeatable) and `scan_id`, and page with `limit`
(1–5000) and `offset`; the `X-Total-Count` header carries the total.

## Public IP lookup

The scanner's public IP appears in "allow-list this address" advice and on the threat map. Set
`PUBLIC_IP` to state it, or `PUBLIC_IP_LOOKUP=off` to never ask api.ipify.org (air-gapped or
privacy-sensitive installations).

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request and push to main: the backend unit tests
(`python -m unittest discover -s tests -t .` with `ENV=development`), the frontend lint and build,
and a build of both images (not pushed). Actions are pinned to commit SHAs; update them deliberately.

## Known CVEs for detected versions

Network scans look up the CVEs that NVD lists for each exact product version Nmap identifies. For
example, `Apache httpd 2.4.25` becomes `cpe:2.3:a:apache:http_server:2.4.25` and NVD returns the CVEs
whose affected-version ranges include it. Each host and port with matches gets one finding,
"<product> <version>: known vulnerabilities for this version". The finding lists the most important
CVEs first: those on CISA's Known Exploited Vulnerabilities list, then the highest CVSS scores.

- Distribution builds (Debian, Ubuntu, RHEL and similar) often backport fixes without changing the
  version. Their matches are reported with lower confidence, and their severity is capped (medium, or
  high when a known-exploited CVE is among them) until the package patch level is confirmed. A
  credentialed scan confirms it.
- Answers are cached in the `cpe_cve_cache` table for `NVD_CPE_CACHE_DAYS` (7 days by default). Hosts
  running the same build share one lookup.
- Without an API key, NVD allows 5 requests per 30 seconds, so a scan that finds 30 new versions
  spends about 3 minutes on this step. Set `NVD_API_KEY` (free) to raise the limit tenfold.
- If NVD can't be reached, the scan still completes and records a warning in its metadata. On
  installations without internet access, set `NVD_VERSION_MATCH=off`.

## Threat feeds

- abuse.ch (MalwareBazaar, URLhaus and ThreatFox) requires a free Auth-Key for its APIs and exports.
  Request one at https://auth.abuse.ch/ and set `ABUSECH_API_KEY`. Without a key, these feeds show as not
  configured and are not contacted.
- External feeds are cached in memory, and pages are served from the cache. Once data is cached, an
  expired entry is still served while a background thread refreshes it. Only the first view after a
  restart waits for the internet.
- IP addresses on the threat map, and in target lookups, are located offline from the free DB-IP Lite
  city and ASN databases (CC BY 4.0; the map's feed list carries the required credit). The API downloads
  them in the background into the data volume (`app/data/geoip`, about 65 MB, 140 MB on disk) and
  downloads them again when they are older than 35 days (`GEOIP_MAX_AGE_DAYS`). It needs 1 GB free
  to start a download and outbound HTTPS to `download.db-ip.com`.
  - Air-gapped: set `GEOIP_DOWNLOAD=off`, copy the `.mmdb` files in yourself and set `GEOIP_CITY_DB`
    and `GEOIP_ASN_DB`. MaxMind GeoLite2-City and GeoLite2-ASN files work too.
  - Until a database is available, the map asks ip-api.com instead. After a failure it waits
    10 minutes before asking again. `THREATMAP_ONLINE_GEO=off` never asks it.

## Web scan pace and Nuclei

Each web scan runs at a pace: `polite`, `balanced`, `normal` or `fast`. The default, `auto`, uses
`fast` for internal hosts and `balanced` for public sites. Setting `WEB_SCAN_PACE` to a preset applies
it to every scan.

- The pace sets ZAP's threads and the request rate of Katana and Nuclei.
- `normal` and `fast` run Nuclei's full HTTP template set, about 25,700 requests including every CVE
  template. At `fast`'s 60 requests a second that takes about 7 minutes per site, and it is usually
  the longest part of a scan of a small lab app.
- `polite` and `balanced` run the generic checks (exposures, misconfigurations, default logins and
  takeovers) plus only the critical CVE templates.
- On a lab-only installation, `NUCLEI_RATE_LIMIT` (requests per second) shortens this. It applies to
  every pace, so leave it unset where the platform also scans production hosts.

The CVE templates are not filtered by detected technology: Nuclei's own detection recognises too few
applications (on DVWA it found neither PHP nor DVWA), so filtering would silently skip real checks.

## Scanning lab targets

The scan guard blocks the platform's own Docker network, because it holds the database, Redis, ZAP and
the API itself. A deliberately vulnerable lab container attached to that network, such as DVWA or
Juice Shop, is blocked too. There are two ways to scan one:

1. **Preferred:** put the lab on its own network that the API and ZAP also join. The guard does not
   block that network. For example:
   `docker network create vap-lab`, then `docker network connect vap-lab dvwa`, then connect the API
   and ZAP containers to `vap-lab` (or add `vap-lab` as an external network for `api` and `zap` in a
   compose override), and scan the lab by its `vap-lab` address.
2. Allow specific lab targets with `SCAN_ALLOWED_TARGETS=dvwa,juice-shop` (host names, IPs or
   CIDRs). This never unblocks the platform's own services, loopback or cloud metadata.

`SCAN_ALLOW_PLATFORM_TARGETS=true` lifts the block on the whole platform network; loopback and cloud
metadata stay blocked. `SCAN_BLOCKED_CIDRS` adds ranges that must never be scanned.

## Persistent data

Report branding and uploads live in the `vap_data` volume (`/app/app/data`). They are no longer
stored in the container. The console's certificate lives in `vap_tls`.

## Upgrading an existing installation to this release

1. Back up first: `pg_dump -Fc`, `.env`, and the API's `/app/app/data` folder:

   ```sh
   docker compose cp api:/app/app/data ./data-before-upgrade
   ```

2. Add the new settings from `.env.example` to `.env`: `FRONTEND_TLS_PORT`, `TLS_HOSTNAMES`,
   `FRONTEND_BASE_URL=https://…`, `DATA_ENCRYPTION_KEY`, and the `BACKUP_*` settings.
3. The API image changed (non-root user, nmap capability), so build it in full. An image layered
   on the old one must switch to `USER root` before deleting `/app/app`.
4. Start the stack, then copy the saved data into the new volume:

   ```sh
   docker compose cp ./data-before-upgrade/. api:/app/app/data
   docker compose exec -u root api chown -R vap:vap /app/app/data
   ```

5. Open firewall access to `FRONTEND_TLS_PORT`.
6. A `docker-compose.override.yml` that publishes `8000:8000` on all interfaces undoes the API's
   localhost binding. Remove that mapping.
