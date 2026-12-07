"""Authenticated (credentialed) host checks over SSH.

For each host where a scan found SSH open, the scan's credentials are tried (read-only commands,
no sudo). From a successful login it collects:
- the OS release and the installed packages, matched against OSV advisories (Debian, Ubuntu,
  Alpine, Rocky, AlmaLinux), which finds vulnerable software a remote scan cannot see;
- a few high-value hardening settings (root login and password login over SSH, empty passwords,
  /etc/shadow permissions).

Host keys are trusted on first use and remembered; a changed key stops the check on that host,
so a man-in-the-middle cannot collect the scan password.
"""
from __future__ import annotations

import io
import ipaddress
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import requests
from sqlalchemy.orm import Session

from app.models.credential import ScanCredential, SSHHostKey
from app.services.crypto import decrypt_secret

logger = logging.getLogger(__name__)

OSV_BATCH_URL = os.getenv("OSV_BATCH_URL", "https://api.osv.dev/v1/querybatch")
OSV_VULN_URL = os.getenv("OSV_VULN_URL", "https://api.osv.dev/v1/vulns")
SSH_TIMEOUT = int(os.getenv("CREDENTIALED_SSH_TIMEOUT", "15"))
MAX_HOSTS = int(os.getenv("CREDENTIALED_MAX_HOSTS", "64"))
MAX_ADVISORY_DETAILS = int(os.getenv("CREDENTIALED_MAX_ADVISORY_DETAILS", "200"))

_PKG_COMMAND = (
    "dpkg-query -W -f='${binary:Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\n' 2>/dev/null"
    " || rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n' 2>/dev/null"
    " || apk info -v 2>/dev/null"
)
_SSHD_COMMAND = (
    "(sshd -T 2>/dev/null || cat /etc/ssh/sshd_config 2>/dev/null)"
    " | grep -Ei '^[[:space:]]*(permitrootlogin|passwordauthentication|permitemptypasswords)[[:space:]]'"
)


class HostKeyChanged(Exception):
    pass


def credential_applies(cred: ScanCredential, host: str) -> bool:
    scope = (cred.host_scope or "").strip()
    if not scope:
        return True
    for item in (s.strip() for s in scope.split(",")):
        if not item:
            continue
        try:
            if ipaddress.ip_address(host) in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            if host.lower() == item.lower() or host.lower().endswith("." + item.lower().lstrip("*.")):
                return True
    return False


def _load_pkey(secret: str, passphrase: str | None):
    import paramiko

    for key_cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return key_cls.from_private_key(io.StringIO(secret), password=passphrase or None)
        except (paramiko.SSHException, ValueError):
            continue
    raise ValueError("The private key could not be read (unsupported format or wrong passphrase).")


def _check_host_key(db: Session, host: str, port: int, key) -> None:
    key_type, key_b64 = key.get_name(), key.get_base64()
    known = db.query(SSHHostKey).filter(SSHHostKey.host == host, SSHHostKey.port == port,
                                        SSHHostKey.key_type == key_type).first()
    if known is None:
        db.add(SSHHostKey(host=host, port=port, key_type=key_type, key_b64=key_b64))
        db.commit()
        return
    if known.key_b64 != key_b64:
        raise HostKeyChanged(f"The SSH host key of {host}:{port} changed since it was first seen. Credentialed "
                             "checks were skipped. If the host was rebuilt, an administrator can reset its key under "
                             "Credentials.")


def open_session(db: Session, cred: ScanCredential, host: str, port: int | None = None):
    """Connect and authenticate. Returns a paramiko SSHClient (caller closes)."""
    import paramiko

    port = port or cred.port or 22
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())

    # Read the host key first (no credentials sent) and check it against what we remember.
    transport = paramiko.Transport((host, port))
    transport.banner_timeout = SSH_TIMEOUT
    try:
        transport.start_client(timeout=SSH_TIMEOUT)
        _check_host_key(db, host, port, transport.get_remote_server_key())
        client.get_host_keys().add(f"[{host}]:{port}" if port != 22 else host,
                                   transport.get_remote_server_key().get_name(), transport.get_remote_server_key())
    finally:
        transport.close()

    secret = decrypt_secret(cred.secret) or ""
    kwargs: dict[str, Any] = dict(hostname=host, port=port, username=cred.username, timeout=SSH_TIMEOUT,
                                  banner_timeout=SSH_TIMEOUT, auth_timeout=SSH_TIMEOUT,
                                  look_for_keys=False, allow_agent=False)
    if cred.kind == "ssh_key":
        kwargs["pkey"] = _load_pkey(secret, decrypt_secret(cred.passphrase))
    else:
        kwargs["password"] = secret
    client.connect(**kwargs)
    return client


def _exec(client, command: str, timeout: int = 60) -> str:
    _stdin, stdout, _stderr = client.exec_command(command, timeout=timeout)
    try:
        return stdout.read().decode("utf-8", "replace")
    except Exception:
        return ""


def parse_os_release(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            out[key.strip()] = value.strip().strip('"')
    return out


def osv_ecosystem(os_release: dict[str, str]) -> str | None:
    ident = (os_release.get("ID") or "").lower()
    version = os_release.get("VERSION_ID") or ""
    if ident == "debian" and version:
        return f"Debian:{version.split('.')[0]}"
    if ident == "ubuntu" and version:
        return f"Ubuntu:{version}:LTS" if "LTS" in (os_release.get("VERSION") or "") else f"Ubuntu:{version}"
    if ident == "alpine" and version:
        return "Alpine:v" + ".".join(version.split(".")[:2])
    if ident == "rocky" and version:
        return f"Rocky Linux:{version.split('.')[0]}"
    if ident == "almalinux" and version:
        return f"AlmaLinux:{version.split('.')[0]}"
    return None


def parse_packages(text: str, ecosystem: str | None) -> list[dict[str, str]]:
    """[{name, version}] keyed the way OSV indexes the ecosystem (source packages for Debian/Ubuntu)."""
    packages: dict[tuple[str, str], dict[str, str]] = {}
    is_deb = bool(ecosystem and ecosystem.split(":")[0] in {"Debian", "Ubuntu"})
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 4:
            binary, version, source, source_version = (p.strip() for p in parts[:4])
            if is_deb:
                name = (source or binary).split(" ")[0] or binary
                ver = source_version or version
            else:
                name, ver = binary, version.removeprefix("0:")
                if source.endswith(".src.rpm"):
                    name = re.sub(r"-[^-]+-[^-]+\.src\.rpm$", "", source) or binary
        else:
            # apk info -v: name-version-rN
            m = re.match(r"^(.+?)-(\d[^-]*-r\d+)$", line.strip())
            if not m:
                continue
            name, ver = m.group(1), m.group(2)
        if name and ver:
            packages[(name, ver)] = {"name": name, "version": ver}
    return list(packages.values())


def osv_lookup(packages: list[dict[str, str]], ecosystem: str) -> dict[tuple[str, str], list[str]]:
    """{(name, version): [advisory ids]} for vulnerable packages."""
    found: dict[tuple[str, str], list[str]] = {}
    for start in range(0, len(packages), 500):
        chunk = packages[start:start + 500]
        queries = [{"package": {"name": p["name"], "ecosystem": ecosystem}, "version": p["version"]} for p in chunk]
        resp = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=60)
        resp.raise_for_status()
        for pkg, result in zip(chunk, resp.json().get("results", [])):
            ids = [v.get("id") for v in (result or {}).get("vulns", []) if v.get("id")]
            if ids:
                found[(pkg["name"], pkg["version"])] = ids
    return found


def _advisory_details(ids: list[str]) -> dict[str, dict[str, Any]]:
    def fetch(vid: str):
        try:
            r = requests.get(f"{OSV_VULN_URL}/{vid}", timeout=20)
            return vid, (r.json() if r.ok else {})
        except requests.RequestException:
            return vid, {}

    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(pool.map(fetch, ids[:MAX_ADVISORY_DETAILS]))


def _cves(vid: str, detail: dict[str, Any]) -> list[str]:
    ids = [vid] + list(detail.get("aliases") or []) + list(detail.get("upstream") or [])
    return sorted({i for i in ids if i.upper().startswith("CVE-")})


def _fixed_version(detail: dict[str, Any], name: str) -> str | None:
    for affected in detail.get("affected") or []:
        if (affected.get("package") or {}).get("name") != name:
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if event.get("fixed"):
                    return event["fixed"]
    return None


def _finding(host: str, port: int, title: str, severity: str, evidence: str, remediation: str,
             metadata: dict[str, Any], cve: str | None = None) -> dict[str, Any]:
    return {
        "title": title, "category": "authenticated", "source": "authenticated", "port": port, "protocol": "tcp",
        "service": "ssh", "state": "open", "severity": severity, "cve_id": cve, "cvss_score": None,
        "confidence": 0.95, "evidence": evidence, "remediation": remediation, "compliance_map": [],
        "metadata": {"host": host, "scanner": "authenticated-ssh", "authenticated": True, **metadata},
    }


def _config_findings(host: str, port: int, sshd: str, shadow_perm: str) -> list[dict[str, Any]]:
    settings = {}
    for line in sshd.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            settings.setdefault(parts[0].lower(), parts[1].strip().lower())
    out = []
    if settings.get("permitrootlogin") == "yes":
        out.append(_finding(host, port, "SSH allows direct root login", "medium",
                            "sshd: PermitRootLogin yes",
                            "Set PermitRootLogin no (or prohibit-password) and sign in as a named user with sudo.",
                            {"check": "sshd.permitrootlogin"}))
    if settings.get("passwordauthentication") == "yes":
        out.append(_finding(host, port, "SSH accepts password logins", "low",
                            "sshd: PasswordAuthentication yes",
                            "Use key-based authentication and set PasswordAuthentication no.",
                            {"check": "sshd.passwordauthentication"}))
    if settings.get("permitemptypasswords") == "yes":
        out.append(_finding(host, port, "SSH permits empty passwords", "high", "sshd: PermitEmptyPasswords yes",
                            "Set PermitEmptyPasswords no.", {"check": "sshd.permitemptypasswords"}))
    perm = (shadow_perm or "").split()
    if perm and perm[0].isdigit() and int(perm[0][-1]) & 4:
        out.append(_finding(host, port, "/etc/shadow is world-readable", "high", f"/etc/shadow mode {perm[0]}",
                            "chmod 640 /etc/shadow (owner root, group shadow).", {"check": "file.shadow"}))
    return out


def check_host(db: Session, cred: ScanCredential, host: str, port: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run the checks on one host. Returns (findings, summary)."""
    client = open_session(db, cred, host, port)
    try:
        os_release = parse_os_release(_exec(client, "cat /etc/os-release 2>/dev/null"))
        kernel = _exec(client, "uname -sr").strip()
        ecosystem = osv_ecosystem(os_release)
        packages = parse_packages(_exec(client, _PKG_COMMAND, timeout=120), ecosystem)
        sshd = _exec(client, _SSHD_COMMAND)
        shadow = _exec(client, "stat -c '%a %U' /etc/shadow 2>/dev/null").strip()
    finally:
        client.close()

    os_name = os_release.get("PRETTY_NAME") or kernel or "unknown OS"
    findings = _config_findings(host, port, sshd, shadow)
    summary: dict[str, Any] = {"host": host, "credential": cred.name, "os": os_name, "kernel": kernel,
                               "packages": len(packages), "ecosystem": ecosystem, "vulnerable_packages": 0}
    if not ecosystem:
        summary["note"] = "Package advisories are not matched for this OS (supported: Debian, Ubuntu, Alpine, Rocky, AlmaLinux)."
        return findings, summary
    try:
        vulnerable = osv_lookup(packages, ecosystem)
    except requests.RequestException as exc:
        summary["note"] = f"OSV advisory lookup failed: {exc}"
        return findings, summary

    all_ids = sorted({vid for ids in vulnerable.values() for vid in ids})
    details = _advisory_details(all_ids)
    summary["vulnerable_packages"] = len(vulnerable)
    for (name, version), ids in sorted(vulnerable.items()):
        cves = sorted({c for vid in ids for c in _cves(vid, details.get(vid, {}))})
        fixed = next((f for vid in ids if (f := _fixed_version(details.get(vid, {}), name))), None)
        evidence = (f"{os_name}: package {name} {version} is affected by {len(ids)} advisories "
                    f"({', '.join(ids[:8])}{'…' if len(ids) > 8 else ''}).")
        findings.append(_finding(
            host, port, f"Vulnerable package: {name}", "medium", evidence,
            f"Update {name} to {fixed} or later." if fixed else f"Install the vendor's security updates for {name}.",
            {"package": name, "installed_version": version, "fixed_version": fixed, "advisories": ids,
             "cve_refs": cves[:50], "ecosystem": ecosystem},
            cve=cves[0] if cves else None,
        ))
    return findings, summary


def run_credentialed_checks(db: Session, credential_ids: list[str], hosts: list[tuple[str, int]],
                            progress=None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Try the scan's credentials on each (host, ssh port). Returns (findings, per-host results)."""
    import uuid as _uuid

    creds = []
    for cid in credential_ids or []:
        try:
            cred = db.get(ScanCredential, _uuid.UUID(str(cid)))
        except ValueError:
            continue
        if cred and cred.enabled and cred.kind in {"ssh_password", "ssh_key"}:
            creds.append(cred)
    findings: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    if not creds:
        return findings, results
    for index, (host, port) in enumerate(hosts[:MAX_HOSTS]):
        if progress:
            progress(index, len(hosts[:MAX_HOSTS]), host)
        outcome = {"host": host, "port": port, "authenticated": False, "credential": None, "error": None}
        for cred in creds:
            if not credential_applies(cred, host):
                continue
            try:
                host_findings, summary = check_host(db, cred, host, port)
            except HostKeyChanged as exc:
                outcome["error"] = str(exc)
                findings.append(_finding(host, port, "SSH host key changed", "medium", str(exc),
                                         "Confirm the host was rebuilt (then reset its key) or investigate a possible "
                                         "man-in-the-middle.", {"check": "ssh.hostkey"}))
                break
            except Exception as exc:  # wrong password, timeout, key format, ...
                outcome["error"] = f"{cred.name}: {type(exc).__name__}: {str(exc)[:200]}"
                continue
            cred.last_used_at = datetime.now(timezone.utc)
            db.commit()
            outcome.update(authenticated=True, credential=cred.name, summary=summary, error=None)
            findings.extend(host_findings)
            break
        results.append(outcome)
    return findings, results
