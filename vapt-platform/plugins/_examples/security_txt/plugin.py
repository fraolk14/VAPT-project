"""Example plugin: report web sites that publish no security.txt (RFC 9116).

To use it, copy this folder one level up (plugins/security_txt/), then in the console go to
Integrations > Plugins, click "Rescan plugins folder", review the code and enable it.
"""
from app.plugin_sdk import ScanContext, VaptPlugin, finding


class SecurityTxt(VaptPlugin):
    name = "security-txt"
    version = "1.0.0"
    description = "Reports web sites without a /.well-known/security.txt contact file (RFC 9116)."

    def check_web(self, url: str, ctx: ScanContext):
        target = ctx.url("/.well-known/security.txt")
        resp = ctx.http_get(target)  # same origin only, with the scan's sign-in headers
        body = resp.text or ""
        if resp.status_code == 200 and "contact:" in body.lower():
            return []
        return [finding(
            "No security.txt contact file",
            "info",
            url=target,
            evidence=f"GET {target} -> HTTP {resp.status_code}",
            remediation="Publish /.well-known/security.txt with a Contact: and an Expires: field so researchers "
                        "can report vulnerabilities (RFC 9116).",
            references=["https://www.rfc-editor.org/rfc/rfc9116"],
            category="configuration",
        )]

    def on_findings(self, findings, ctx):
        # Enrichment example: on_findings sees every finding of the scan before it is stored.
        for f in findings:
            f.setdefault("metadata", {}).setdefault("plugin_tags", []).append("security-txt-reviewed")
        return findings
