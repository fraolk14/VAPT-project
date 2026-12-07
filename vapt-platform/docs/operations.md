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
