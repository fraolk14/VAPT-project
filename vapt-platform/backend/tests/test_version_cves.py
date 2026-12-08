"""Known CVEs for the exact product versions Nmap identifies (NVD lookup by CPE, cached)."""
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import app.models.vulnerability  # noqa: F401
from app.models.vulnerability import CpeCveCache
from app.services import version_cves
from app.services.nmap_scanner import parse_nmap_xml
from app.services.orchestrator import used_correlation_sources
from app.services.vulnerability_correlation import clean_compliance_map, correlate_finding
from tests.auth_testkit import make_db

NMAP_XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="10.0.0.5" addrtype="ipv4"/><hostnames/><ports>
<port protocol="tcp" portid="80"><state state="open"/>
 <service name="http" product="Apache httpd" version="2.4.25" extrainfo="(Debian)" method="probed" conf="10">
 <cpe>cpe:/a:apache:http_server:2.4.25</cpe></service></port>
<port protocol="tcp" portid="22"><state state="open"/>
 <service name="ssh" product="OpenSSH" version="7.4p1 Debian 10+deb9u7" extrainfo="protocol 2.0" method="probed" conf="10">
 <cpe>cpe:/a:openbsd:openssh:7.4p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
<port protocol="tcp" portid="8080"><state state="open"/>
 <service name="http" product="Jetty" version="9.4.1" method="probed" conf="10">
 <cpe>cpe:/a:eclipse:jetty:9.4.1</cpe></service></port>
</ports></host></nmaprun>"""


def nvd_answer(cpe):
    if "http_server" in cpe:
        return {"total": 3, "cves": [
            {"id": "CVE-2017-7679", "score": 9.8, "severity": "critical", "kev": False},
            {"id": "CVE-2019-0211", "score": 7.8, "severity": "high", "kev": True},
            {"id": "CVE-2017-9798", "score": 7.5, "severity": "high", "kev": False}]}
    if "jetty" in cpe:
        return {"total": 1, "cves": [{"id": "CVE-2017-7657", "score": 9.8, "severity": "critical", "kev": False}]}
    return {"total": 0, "cves": []}


class CpeTests(unittest.TestCase):
    def test_cpe23(self):
        self.assertEqual(version_cves.cpe23("cpe:/a:apache:http_server:2.4.25"),
                         "cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*")
        self.assertEqual(version_cves.cpe23("cpe:/a:openbsd:openssh:7.4p1"),
                         "cpe:2.3:a:openbsd:openssh:7.4:p1:*:*:*:*:*:*")
        # version taken from nmap's version field when the CPE has none
        self.assertEqual(version_cves.cpe23("cpe:/a:nginx:nginx", "1.18.0 (Ubuntu)"),
                         "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*")
        self.assertIsNone(version_cves.cpe23("cpe:/o:linux:linux_kernel", "7.4p1 Debian"))  # not the OS's version
        for bad in ("cpe:/o:linux:linux_kernel", "cpe:/a:apache:http_server", "cpe:/a:apache:http_server:latest",
                    "cpe:/a:ap ache:x:1.0", "cpe:/x:a:b:1.0", "not-a-cpe", ""):
            self.assertIsNone(version_cves.cpe23(bad), bad)

    def test_backport_detection(self):
        self.assertTrue(version_cves.backport_possible("7.4p1 Debian 10+deb9u7"))
        self.assertTrue(version_cves.backport_possible(None, "(Ubuntu)"))
        self.assertTrue(version_cves.backport_possible("2.4.6 (Red Hat Enterprise Linux)"))
        self.assertFalse(version_cves.backport_possible("2.4.58", "Apache httpd"))

    def test_nmap_parser_keeps_cpes(self):
        ports = {f["port"]: f for f in parse_nmap_xml(NMAP_XML) if not f["metadata"].get("script_id")}
        self.assertEqual(ports[80]["metadata"]["nmap_cpe"], ["cpe:/a:apache:http_server:2.4.25"])
        self.assertEqual(len(ports[22]["metadata"]["nmap_cpe"]), 2)


class LookupTests(unittest.TestCase):
    def setUp(self):
        self.Session = make_db(["cpe_cve_cache"])
        version_cves._failed.clear()
        os.environ["NVD_REQUEST_INTERVAL"] = "0"
        self.addCleanup(os.environ.pop, "NVD_REQUEST_INTERVAL", None)

    def test_findings_cache_and_severity(self):
        fetch = mock.Mock(side_effect=nvd_answer)
        db = self.Session()
        findings, summary = version_cves.version_cve_findings(db, parse_nmap_xml(NMAP_XML), fetch=fetch)
        self.assertEqual(fetch.call_count, 3)  # apache, openssh, jetty (kernel CPE has no version)
        self.assertEqual(summary, {"status": "ok", "versions_checked": 3, "with_known_cves": 2, "findings": 2})
        by_port = {f["port"]: f for f in findings}

        apache = by_port[80]
        self.assertEqual(apache["title"], "Apache httpd 2.4.25: known vulnerabilities for this version")
        self.assertEqual(apache["cve_id"].split(", ")[0], "CVE-2019-0211")  # known-exploited first
        self.assertEqual(apache["cvss_score"], 9.8)
        self.assertEqual(apache["severity"], "high")  # Debian build: capped (high, because one CVE is KEV)
        self.assertLess(apache["confidence"], 0.6)
        self.assertTrue(apache["metadata"]["backport_possible"])
        self.assertEqual(apache["metadata"]["known_exploited"], ["CVE-2019-0211"])
        self.assertIn("backported", apache["evidence"])

        jetty = by_port[8080]
        self.assertEqual(jetty["severity"], "critical")  # upstream build: not capped
        self.assertFalse(jetty["metadata"]["backport_possible"])

        # second scan: served from the cache, no NVD calls
        findings2, summary2 = version_cves.version_cve_findings(db, parse_nmap_xml(NMAP_XML), fetch=fetch)
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual(len(findings2), 2)
        db.close()

    def test_expired_cache_refreshes_and_failure_falls_back(self):
        db = self.Session()
        cpe = "cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*"
        db.add(CpeCveCache(cpe=cpe, fetched_at=datetime.now(timezone.utc) - timedelta(days=30), total=1,
                           cves=[{"id": "CVE-2017-7679", "score": 9.8, "kev": False}]))
        db.commit()
        failing = mock.Mock(side_effect=OSError("network down"))
        result = version_cves.lookup(db, cpe, fetch=failing)
        self.assertTrue(result["stale"])  # stale data beats nothing
        self.assertEqual(result["cves"][0]["id"], "CVE-2017-7679")
        version_cves.lookup(db, cpe, fetch=failing)
        self.assertEqual(failing.call_count, 1)  # backs off after a failure
        self.assertIsNone(version_cves.lookup(db, "cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*", fetch=failing))
        db.close()

    def test_unreachable_nvd_is_reported(self):
        db = self.Session()
        findings, summary = version_cves.version_cve_findings(
            db, parse_nmap_xml(NMAP_XML), fetch=mock.Mock(side_effect=OSError("offline")))
        self.assertEqual(findings, [])
        self.assertEqual(summary["status"], "unavailable")
        self.assertIn("NVD could not be reached", summary["warning"])
        db.close()

    def test_switch_off(self):
        with mock.patch.dict(os.environ, {"NVD_VERSION_MATCH": "off"}):
            fetch = mock.Mock()
            self.assertEqual(version_cves.version_cve_findings(None, parse_nmap_xml(NMAP_XML), fetch=fetch),
                             ([], {"status": "off"}))
            fetch.assert_not_called()


class ProvenanceTests(unittest.TestCase):
    def test_version_findings_skip_recorrelation(self):
        finding = version_cves.build_finding(
            {"port": 80, "protocol": "tcp", "metadata": {"host": "h", "nmap_product": "Apache httpd"}},
            "cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*", nvd_answer("http_server"))
        with mock.patch("app.services.vulnerability_correlation.lookup_nvd") as nvd:
            out = correlate_finding(finding)
            nvd.assert_not_called()
        self.assertEqual(out["cve_id"], finding["cve_id"])
        self.assertEqual(out["metadata"]["correlation"]["sources"], {"nvd": "matched"})
        self.assertEqual(used_correlation_sources([out]), ["NVD (CVEs for the detected version)", "NVD"])

    def test_no_source_names_in_compliance_map(self):
        item = {"title": "Exposed apache", "category": "network", "source": "nmap", "cve_id": "CVE-2021-41773",
                "compliance_map": ["NIST RA-5"], "metadata": {}}
        with mock.patch("app.services.vulnerability_correlation.lookup_nvd", return_value={"cvss_score": 7.5}), \
                mock.patch("app.services.vulnerability_correlation.lookup_osv", return_value={}):
            out = correlate_finding(item)
        self.assertEqual(out["compliance_map"], ["NIST RA-5"])
        self.assertEqual(out["metadata"]["correlation"]["sources"], {"nvd": "matched", "osv": "unavailable"})
        self.assertTrue(any("cve.org" in r for r in out["metadata"]["correlation"]["references"]))
        self.assertEqual(used_correlation_sources([out]), ["NVD"])
        self.assertEqual(clean_compliance_map(["PCI DSS 6.3.3", "Snyk Security Database", "CVE/NVD"]), ["PCI DSS 6.3.3"])


if __name__ == "__main__":
    unittest.main()
