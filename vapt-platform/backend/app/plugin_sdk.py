"""VAPT platform plugin SDK.

A plugin is a Python package in the plugins directory (PLUGINS_DIR, default /app/plugins; mounted
from ./plugins in docker-compose). Each package has a `plugin.py` defining one subclass of
`VaptPlugin`. The platform discovers it at start-up; an administrator must enable it under
Integrations > Plugins before it runs (plugins run with the platform's privileges).

    # plugins/legacy_banner/plugin.py
    from app.plugin_sdk import ScanContext, VaptPlugin, finding

    class LegacyBanner(VaptPlugin):
        name = "legacy-banner"
        version = "1.0.0"
        description = "Flags web servers that announce an end-of-life version."

        def check_web(self, url, ctx):
            resp = ctx.http_get(url)          # same-origin only, with the scan's sign-in headers
            server = resp.headers.get("Server", "")
            if "Apache/2.2" in server:
                return [finding("Apache 2.2 is end of life", "high", url=url, evidence=f"Server: {server}",
                                remediation="Upgrade to a supported Apache release.")]
            return []

Hooks (implement any of them):
- check_web(url, ctx)            -> list of findings for a web scan's target
- check_host(host, ports, ctx)   -> list of findings for a host found by a network scan
- on_findings(findings, ctx)     -> the findings list, enriched or filtered, before it is stored

Each hook runs with a time limit (PLUGIN_TIMEOUT_SECONDS). Errors are recorded on the plugin and
never stop the scan. Declarative HTTP checks need no code at all: see services/plugins.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

SEVERITIES = ("info", "low", "medium", "high", "critical")
SDK_VERSION = "1.0"


def finding(title: str, severity: str = "medium", *, url: str | None = None, host: str | None = None,
            port: int = 0, protocol: str = "tcp", evidence: str = "", remediation: str = "",
            cve: str | None = None, cvss: float | None = None, references: list[str] | None = None,
            category: str | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a finding in the platform's normalized format."""
    sev = (severity or "medium").lower()
    if sev not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    parsed = urlparse(url) if url else None
    if parsed and not port:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    meta: dict[str, Any] = dict(extra or {})
    if url:
        meta["url"] = url
    if host or (parsed and parsed.hostname):
        meta["host"] = host or parsed.hostname
    if references:
        meta["references"] = list(references)[:20]
    return {"title": str(title)[:300], "severity": sev, "category": category or ("web" if url else "network"),
            "port": int(port or 0), "protocol": protocol, "state": "open", "service": None,
            "evidence": str(evidence)[:8000], "remediation": str(remediation)[:4000], "cve_id": cve,
            "cvss_score": cvss, "confidence": 0.7, "metadata": meta}


@dataclass
class ScanContext:
    """What a hook may know about the scan. `http_get` only reaches the scanned origin."""
    scan_id: str
    scan_type: str
    target: str
    tenant_id: str
    auth_headers: list[str] = field(default_factory=list)
    _http: Callable[..., Any] | None = None

    def http_get(self, url: str, **kwargs):
        if self._http is None:
            raise RuntimeError("HTTP is not available to this hook")
        return self._http("GET", url, **kwargs)

    def http_request(self, method: str, url: str, **kwargs):
        if self._http is None:
            raise RuntimeError("HTTP is not available to this hook")
        return self._http(method, url, **kwargs)

    def url(self, path: str) -> str:
        return urljoin(self.target if self.target.endswith("/") else self.target + "/", path.lstrip("/"))


class VaptPlugin:
    name: str = ""
    version: str = "1.0.0"
    description: str = ""

    def check_web(self, url: str, ctx: ScanContext) -> list[dict[str, Any]]:
        return []

    def check_host(self, host: str, ports: list[int], ctx: ScanContext) -> list[dict[str, Any]]:
        return []

    def on_findings(self, findings: list[dict[str, Any]], ctx: ScanContext) -> list[dict[str, Any]]:
        return findings

    @classmethod
    def hooks(cls) -> list[str]:
        return [h for h in ("check_web", "check_host", "on_findings") if getattr(cls, h) is not getattr(VaptPlugin, h)]
