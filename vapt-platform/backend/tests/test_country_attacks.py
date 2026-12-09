"""Attacks aimed at one country (/threat-intelligence/live-map/country/{cc}/attacks): real records only."""
import os
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import app.models.operations  # noqa: F401  (register tables)
import app.models.scan  # noqa: F401
from app.models.asset import Asset
from app.models.finding import AuditLog
from app.models.operations import MonitoringEvent
from app.routers import auth as auth_router
from app.routers import threat_intelligence as ti_router
from app.services import country_attacks as ca
from app.services import live_threat_map as ltm
from tests.auth_testkit import add_user, make_client

PW = "Correct-Horse-42!"
TABLES = ["scans", "assets", "monitoring_events"]
HOME = {"label": "Your network", "country": "Ethiopia", "cc": "ET", "city": "Burayu", "lat": 9.07, "lon": 38.66}
GEO = {
    "45.155.205.233": {"country": "The Netherlands", "cc": "NL", "city": "", "lat": 52.4, "lon": 4.9, "asn": "AS1"},
    "196.188.10.20": {"country": "Ethiopia", "cc": "ET", "city": "Addis Ababa", "lat": 9.0, "lon": 38.7, "asn": "AS24757"},
    "196.188.20.30": {"country": "Ethiopia", "cc": "ET", "city": "Addis Ababa", "lat": 9.0, "lon": 38.7, "asn": "AS24757"},
    "41.90.10.10": {"country": "Kenya", "cc": "KE", "city": "Nairobi", "lat": -1.3, "lon": 36.8, "asn": "AS33771"},
}
DNS = {("PTR", "196.188.10.20"): "mail.example.et", ("A", "www.example.et"): "196.188.20.30"}
NOW = datetime.now(timezone.utc)


def _victims(rows_by_cc):
    def country_victims(cc, days=30):
        rows = rows_by_cc.get(cc.upper(), [])
        ltm._victim_cache[f"countryvictims/{cc.upper()}"] = (time.time(), rows)
        return rows
    return country_victims


class CountryAttackTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router, ti_router.router, extra_tables=TABLES)
        add_user(self.Session, "root", role="admin")
        add_user(self.Session, "ana", role="analyst")
        add_user(self.Session, "vic", role="viewer")
        self.tokens = {}
        self.victims = {}
        ca._dns_cache.clear()
        patches = [
            mock.patch.object(ltm, "home_location", return_value=dict(HOME)),
            mock.patch.object(ltm, "geolocate", side_effect=lambda ips: {ip: GEO[ip] for ip in ips if ip in GEO}),
            mock.patch.object(ltm, "country_victims", side_effect=lambda cc, days=30: _victims(self.victims)(cc, days)),
            # The map's own feeds must not be used: they don't say which country was attacked.
            mock.patch.object(ltm, "get_live_map", side_effect=AssertionError("threat map feeds used")),
            mock.patch.object(ca, "_dns_lookup", side_effect=lambda kind, value: DNS.get((kind, value))),
            mock.patch.dict(ltm._victim_cache, clear=True),
            mock.patch.dict(os.environ, {"PUBLIC_IP": "196.188.1.1", "FRONTEND_BASE_URL": "https://localhost:18443"}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _h(self, user):
        if user not in self.tokens:
            self.tokens[user] = self.client.post("/auth/login", data={"username": user, "password": PW}).json()["access_token"]
        return {"Authorization": f"Bearer {self.tokens[user]}"}

    def _get(self, cc="ET", user="root", **params):
        r = self.client.get(f"/threat-intelligence/live-map/country/{cc}/attacks", headers=self._h(user), params=params)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _add(self, *rows):
        db = self.Session()
        db.add_all(rows)
        db.commit()
        db.close()

    def _event(self, dest, src="45.155.205.233", age=timedelta(hours=1), payload=None, target=None, **kw):
        body = {"src_ip": src, "dest_ip": dest, "alert": {"signature": "ET SCAN Suspicious inbound to MSSQL port 1433"}}
        if dest is None:
            body.pop("dest_ip")
        return MonitoringEvent(source=kw.get("source", "suricata"), event_type=kw.get("event_type", "ids_alert"),
                               target=target or dest or "-", severity="high", payload=payload or body,
                               created_at=NOW - age)

    def _signin(self, ip, reason="bad_credentials", age=timedelta(minutes=5)):
        return AuditLog(actor="someone", action="auth.login_failed", resource_type="user", resource_id="-",
                        outcome="failure", details={"ip_address": ip, "reason": reason}, created_at=NOW - age)

    # -- the fields of a row --------------------------------------------------------------------------
    def test_ids_event_gives_every_field(self):
        self._add(self._event("196.188.10.20"))
        data = self._get()
        self.assertEqual(data["total"], 1)
        row = data["attacks"][0]
        self.assertEqual(row["attack_type"], "IDS alert: ET SCAN Suspicious inbound to MSSQL port 1433")
        self.assertEqual((row["source_ip"], row["source_country"], row["source_cc"]), ("45.155.205.233", "The Netherlands", "NL"))
        self.assertEqual(row["destination_ip"], "196.188.10.20")
        self.assertEqual(row["destination_hostname"], "mail.example.et")  # reverse DNS
        self.assertIn("reverse DNS", row["destination_basis"])
        self.assertEqual(row["data_source"], "monitoring")
        self.assertEqual(row["data_source_label"], "suricata (sent to this console)")
        self.assertTrue(row["time"])
        self.assertEqual(data["field_notes"], {})

    def test_private_destination_is_the_consoles_network_and_named_from_assets(self):
        self._add(Asset(asset_name="pfSense - Login", hostname="Pfsense", ip_address="192.168.10.1"),
                  self._event("192.168.10.1", src="10.0.0.9"))
        row = self._get()["attacks"][0]
        self.assertEqual(row["destination_hostname"], "Pfsense")
        self.assertIn("private address on this console's network", row["destination_basis"])
        self.assertEqual(row["source_country"], "Internal network")
        self.assertIsNone(row["source_cc"])
        # The console is in Ethiopia, so its private network is not in Kenya.
        self.assertEqual(self._get("KE")["attacks"], [])

    def test_destination_named_only_is_addressed_from_assets_or_dns(self):
        self._add(Asset(asset_name="estiflab", hostname="estiflab.et", ip_address="196.188.10.20"),
                  self._event(None, target="estiflab.et"),
                  self._event(None, target="https://www.example.et/login", age=timedelta(hours=2)))
        rows = self._get()["attacks"]
        self.assertEqual([(r["destination_hostname"], r["destination_ip"]) for r in rows],
                         [("estiflab.et", "196.188.10.20"), ("www.example.et", "196.188.20.30")])
        self.assertEqual(rows[0]["destination_basis"], "address from your assets")
        self.assertEqual(rows[1]["destination_basis"], "address from DNS")

    # -- filtering ------------------------------------------------------------------------------------
    def test_only_attacks_on_the_country_inside_the_period(self):
        self._add(self._event("196.188.10.20"),
                  self._event("41.90.10.10"),  # Kenya
                  self._event("196.188.20.30", age=timedelta(days=40)),
                  self._event(None, target="no-such-host.invalid"))  # cannot be placed anywhere
        et = self._get()
        self.assertEqual([r["destination_ip"] for r in et["attacks"]], ["196.188.10.20", "196.188.20.30"])
        self.assertEqual([r["destination_ip"] for r in self._get(days=30)["attacks"]], ["196.188.10.20"])
        self.assertEqual([r["destination_ip"] for r in self._get("ke")["attacks"]], ["41.90.10.10"])
        monitoring = next(s for s in et["sources"] if s["key"] == "monitoring")
        self.assertIn("1 could not be placed", monitoring["note"])

    def test_signins_from_public_addresses_count_for_the_consoles_country_only(self):
        self._add(self._signin("45.155.205.233"), self._signin("172.18.0.1", reason="bad_mfa_code"))
        data = self._get()
        self.assertEqual(len(data["attacks"]), 1)
        row = data["attacks"][0]
        self.assertEqual(row["attack_type"], "Failed sign-in to this console (wrong password)")
        self.assertEqual((row["source_ip"], row["source_cc"]), ("45.155.205.233", "NL"))
        self.assertEqual(row["destination_ip"], "196.188.1.1")  # this console's public address
        self.assertIsNone(row["destination_hostname"])  # FRONTEND_BASE_URL is localhost: no public name
        self.assertEqual(data["field_notes"]["destination_hostname"]["missing"], 1)
        signin = next(s for s in data["sources"] if s["key"] == "console_signin")
        self.assertIn("1 from inside the network left out", signin["note"])
        ke = self._get("KE")
        self.assertEqual(ke["attacks"], [])
        self.assertEqual(next(s for s in ke["sources"] if s["key"] == "console_signin")["status"], "not_applicable")

    def test_ransomware_claims_leave_the_source_unknown(self):
        self.victims["ET"] = [{"victim": "Example PLC", "group": "akira", "sector": "", "cc": "ET", "website": "https://www.example.et/",
                               "discovered": "2026-11-20 08:00:00", "attack_date": "2026-11-12", "url": "https://ransomware.live/x"}]
        data = self._get()
        row = data["attacks"][0]
        self.assertEqual(row["attack_type"], "Ransomware: akira")
        self.assertEqual((row["destination_hostname"], row["destination_ip"]), ("www.example.et", "196.188.20.30"))
        self.assertEqual(row["destination_name"], "Example PLC")
        self.assertEqual(row["destination_basis"], "website's DNS address")
        self.assertIsNone(row["source_ip"])
        self.assertIsNone(row["source_country"])
        self.assertTrue(row["time"].startswith("2026-11-12"))
        self.assertEqual(row["time_precision"], "day")
        self.assertTrue(row["reported_at"].startswith("2026-11-20"))
        self.assertEqual(set(data["field_notes"]), {"source_ip", "source_country"})
        self.assertEqual(data["field_notes"]["source_ip"]["sources"], ["ransomware.live (leak-site claims)"])

    def test_newest_first_with_a_limit(self):
        self.victims["ET"] = [{"victim": "Old Co", "group": "g", "website": "", "discovered": (NOW - timedelta(days=3)).isoformat(),
                               "attack_date": "", "url": ""}]
        self._add(self._event("196.188.10.20", age=timedelta(hours=5)), self._signin("45.155.205.233", age=timedelta(hours=1)))
        data = self._get(limit=2)
        self.assertEqual(data["total"], 3)
        self.assertEqual([r["data_source"] for r in data["attacks"]], ["console_signin", "monitoring"])
        self.assertEqual(self._get()["attacks"][-1]["destination_basis"], "the claim names no website")

    # -- honesty: nothing without a real source ---------------------------------------------------------
    def test_no_rows_without_a_real_source(self):
        data = self._get()
        self.assertEqual((data["attacks"], data["total"], data["field_notes"]), ([], 0, {}))
        status = {s["key"]: s["status"] for s in data["sources"]}
        self.assertEqual(status, {"monitoring": "no_data", "console_signin": "no_data", "ransomware_live": "no_data",
                                  "threat_map_feeds": "not_applicable"})
        self.assertIn("POST /api/operations/monitoring/alerts", data["sources"][0]["note"])

    def test_unreachable_ransomware_live_is_reported_not_hidden(self):
        with mock.patch.object(ltm, "country_victims", return_value=[]):
            data = self._get()
        self.assertEqual(data["attacks"], [])
        self.assertEqual(next(s for s in data["sources"] if s["key"] == "ransomware_live")["status"], "unavailable")

    def test_unknown_console_location_places_no_internal_events(self):
        self._add(self._event("192.168.10.1"), self._signin("45.155.205.233"))
        with mock.patch.object(ltm, "home_location", return_value=None):
            data = self._get()
        self.assertEqual(data["attacks"], [])
        self.assertIsNone(data["console"])
        self.assertEqual(next(s for s in data["sources"] if s["key"] == "console_signin")["status"], "unavailable")

    # -- who sees what --------------------------------------------------------------------------------
    def test_viewers_do_not_see_the_consoles_own_events(self):
        self.victims["ET"] = [{"victim": "Example PLC", "group": "akira", "website": "", "discovered": NOW.isoformat(),
                               "attack_date": "", "url": ""}]
        self._add(self._event("196.188.10.20"), self._signin("45.155.205.233"))
        self.assertEqual(self._get(user="ana")["total"], 3)
        data = self._get(user="vic")
        self.assertEqual([r["data_source"] for r in data["attacks"]], ["ransomware_live"])
        status = {s["key"]: s["status"] for s in data["sources"]}
        self.assertEqual((status["monitoring"], status["console_signin"]), ("restricted", "restricted"))

    def test_rejects_bad_codes_and_anonymous_callers(self):
        self.assertEqual(self.client.get("/threat-intelligence/live-map/country/ETH/attacks", headers=self._h("root")).status_code, 400)
        self.assertEqual(self.client.get("/threat-intelligence/live-map/country/E1/attacks", headers=self._h("root")).status_code, 400)
        self.assertEqual(self.client.get("/threat-intelligence/live-map/country/ET/attacks", headers=self._h("root"),
                                         params={"limit": 501}).status_code, 422)
        self.assertEqual(self.client.get("/threat-intelligence/live-map/country/ET/attacks").status_code, 401)


class FakeResponse:
    def __init__(self, status, body):
        self.status_code, self.body = status, body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise ltm.requests.HTTPError(f"{self.status_code} Client Error: TOO MANY REQUESTS")

    def json(self):
        return self.body


class VictimFetchTests(unittest.TestCase):
    """ransomware.live answers about one request a minute per path: never ask twice at once."""

    def setUp(self):
        for target in (ltm._victim_cache, ltm._victim_failed, ltm._feed_status):
            p = mock.patch.dict(target, clear=True)
            p.start()
            self.addCleanup(p.stop)
        self.calls = []

    def _get(self, status, gate=None):
        def get(url, **kwargs):
            self.calls.append(url)
            if gate:
                gate.wait(2)
            return FakeResponse(status, [{"victim": "Example PLC", "country": "ET", "group": "akira", "discovered": NOW.isoformat()}])
        return get

    def test_concurrent_callers_share_one_download(self):
        gate, results = threading.Event(), []
        with mock.patch.object(ltm.requests, "get", side_effect=self._get(200, gate)):
            threads = [threading.Thread(target=lambda: results.append(ltm.country_victims("ET", days=30))) for _ in range(3)]
            for t in threads:
                t.start()
            time.sleep(0.2)
            gate.set()
            for t in threads:
                t.join(5)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual([len(r) for r in results], [1, 1, 1])

    def test_a_refused_download_is_not_repeated_for_a_minute(self):
        with mock.patch.object(ltm.requests, "get", side_effect=self._get(429)):
            self.assertEqual(ltm.country_victims("ET"), [])
            self.assertEqual(ltm.country_victims("ET"), [])
            self.assertEqual(len(self.calls), 1)
            self.assertEqual(ltm._feed_status["ransomware_live"]["status"], "unavailable")
            ltm._victim_failed["countryvictims/ET"] -= ltm.VICTIM_RETRY_SECONDS + 1
            ltm.country_victims("ET")
            self.assertEqual(len(self.calls), 2)


class ParsingTests(unittest.TestCase):
    def test_ip_and_host_parsing(self):
        self.assertEqual(ca._ip("45.155.205.233:1433"), "45.155.205.233")
        self.assertEqual(ca._ip("[2001:db8::1]"), "2001:db8::1")
        self.assertIsNone(ca._ip("not-an-ip"))
        self.assertEqual(ca._host("https://WWW.Example.et:8443/login"), "www.example.et")
        self.assertEqual(ca._host("IPCOM_Fraol"), "ipcom_fraol")
        self.assertIsNone(ca._host("302 Found"))
        self.assertIsNone(ca._host("196.188.10.20"))

    def test_dns_waits_only_so_long(self):
        release = threading.Event()
        ca._dns_cache.clear()
        with mock.patch.object(ca, "DNS_BATCH_SECONDS", 0.05), \
                mock.patch.object(ca, "_dns_lookup", side_effect=lambda kind, value: release.wait(5) and None):
            started = time.time()
            self.assertEqual(ca.resolve_many([("A", "slow.example.et")]), {("A", "slow.example.et"): None})
            self.assertLess(time.time() - started, 1)
        release.set()
        self.assertNotIn(("A", "slow.example.et"), ca._dns_cache)  # asked again next time


if __name__ == "__main__":
    unittest.main()
