"""Bulk IDS / firewall alert ingest (POST /operations/monitoring/alerts) and its use by the attack map."""
import gzip
import json
import os
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import app.models.finding  # noqa: F401  (register tables)
import app.models.operations  # noqa: F401
import app.models.platform  # noqa: F401
import app.models.scan  # noqa: F401
from app.models.operations import MonitoringEvent, MonitoringRule, SecurityIncident
from app.models.scan import Scan
from app.routers import auth as auth_router
from app.routers import operations as operations_router
from app.routers import threat_intelligence as ti_router
from app.services import alert_ingest
from app.services import country_attacks as ca
from app.services import live_threat_map as ltm
from app.services.platform import create_api_key
from tests.auth_testkit import add_user, make_client

PW = "Correct-Horse-42!"
TABLES = ["scans", "assets", "findings", "monitoring_events", "monitoring_rules", "security_incidents", "public_api_keys"]
URL = "/operations/monitoring/alerts"
NOW = datetime.now(timezone.utc)
EAT = timezone(timedelta(hours=3))
HOME = {"label": "Your network", "country": "Ethiopia", "cc": "ET", "city": "Burayu", "lat": 9.07, "lon": 38.66}
GEO = {
    "45.155.205.233": {"country": "The Netherlands", "cc": "NL", "city": "", "lat": 52.4, "lon": 4.9, "asn": "AS1"},
    "196.188.10.20": {"country": "Ethiopia", "cc": "ET", "city": "Addis Ababa", "lat": 9.0, "lon": 38.7, "asn": "AS24757"},
    "41.90.10.10": {"country": "Kenya", "cc": "KE", "city": "Nairobi", "lat": -1.3, "lon": 36.8, "asn": "AS33771"},
}


def eve_time(minutes_ago=5):
    """Suricata's own timestamp format: local time with a +HHMM offset."""
    return (NOW - timedelta(minutes=minutes_ago)).astimezone(EAT).strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def eve(signature="ET SCAN Suspicious inbound to MSSQL port 1433", src="45.155.205.233", dst="196.188.10.20",
        severity=2, minutes_ago=5, **extra):
    return {"timestamp": eve_time(minutes_ago), "flow_id": 1234567890 + minutes_ago, "in_iface": "igb0",
            "event_type": "alert", "src_ip": src, "src_port": 51234, "dest_ip": dst, "dest_port": 1433, "proto": "TCP",
            "alert": {"action": "allowed", "gid": 1, "signature_id": 2010935, "rev": 3, "signature": signature,
                      "category": "Potentially Bad Traffic", "severity": severity},
            "host": "pfsense-ids", "payload": "AAAAAAAA", "packet": "RQAAKAAAAABA", **extra}


def filterlog(action="block", direction="in", src="45.155.205.233", dst="196.188.10.20", dport=22, iface="igb0"):
    return f"5,,,1000000103,{iface},match,{action},{direction},4,0x0,,242,54321,0,none,6,tcp,40,{src},{dst},49865,{dport},0,S,1234567,,1025,,"


class IngestTestCase(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router, operations_router.router, ti_router.router,
                                                extra_tables=TABLES)
        add_user(self.Session, "root", role="admin")
        self.ana = add_user(self.Session, "ana", role="analyst")
        self.vic = add_user(self.Session, "vic", role="viewer")
        db = self.Session()
        _, self.key = create_api_key(db, "pfsense forwarder", "analyst", owner_user_id=self.ana.id)
        _, self.viewer_key = create_api_key(db, "read only", "viewer", owner_user_id=self.vic.id)
        db.close()
        self.tokens = {}
        alert_ingest._seen.clear()
        alert_ingest._seen_order.clear()
        alert_ingest._rate.clear()
        alert_ingest._last_prune["at"] = time.time()  # pruning is tested on its own

    def _h(self, user):
        if user not in self.tokens:
            self.tokens[user] = self.client.post("/auth/login", data={"username": user, "password": PW}).json()["access_token"]
        return {"Authorization": f"Bearer {self.tokens[user]}"}

    def post(self, body, key=None, headers=None, raw=None, **params):
        h = {"X-API-Key": key or self.key, **(headers or {})}
        if raw is None:
            raw = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        return self.client.post(URL, content=raw, headers=h, params=params)

    def rows(self):
        db = self.Session()
        try:
            return db.query(MonitoringEvent).order_by(MonitoringEvent.created_at.desc()).all()
        finally:
            db.close()


class FormatTests(IngestTestCase):
    def test_suricata_alerts_are_stored_with_their_record_and_time(self):
        flow = {"timestamp": eve_time(), "flow_id": 99, "event_type": "flow", "src_ip": "45.155.205.233", "dest_ip": "196.188.10.20"}
        r = self.post([eve(severity=1), flow])
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json(), {"received": 2, "stored": 1, "merged": 0, "duplicates": 0, "skipped": 1,
                                    "skip_reasons": {"not an alert (Suricata flow record)": 1}})
        [row] = self.rows()
        self.assertEqual((row.source, row.event_type, row.target, row.severity, row.status),
                         ("pfsense-ids", "ids_alert", "196.188.10.20", "high", "ingested"))
        self.assertEqual(row.payload["alert"]["signature"], "ET SCAN Suspicious inbound to MSSQL port 1433")
        self.assertNotIn("packet", row.payload)  # raw packet bytes are not kept
        self.assertNotIn("payload", row.payload)
        stored = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=timezone.utc)
        self.assertLess(abs((stored - (NOW - timedelta(minutes=5))).total_seconds()), 1)  # the alert's own time

    def test_suricata_eve_inside_a_syslog_message(self):
        r = self.post([{"appname": "suricata", "hostname": "edge", "message": "suricata[812]: " + json.dumps(eve(host=None))}])
        self.assertEqual(r.json()["stored"], 1)
        self.assertEqual(self.rows()[0].source, "edge")

    def test_pfsense_filterlog_keeps_inbound_blocks_from_the_internet_only(self):
        records = [
            f"<134>Dec  9 10:00:00 pfSense filterlog[4321]: {filterlog()}",  # raw BSD syslog line
            {"appname": "filterlog", "hostname": "pfsense.ipcom", "message": filterlog(dport=3389), "source_ip": "192.168.10.1"},
            {"message": f"<134>1 2026-12-09T10:00:00+03:00 pfSense filterlog 4321 - - {filterlog(dport=445)}"},  # RFC 5424
            {"appname": "filterlog", "message": filterlog(action="pass")},
            {"appname": "filterlog", "message": filterlog(direction="out")},
            {"appname": "filterlog", "message": filterlog(src="192.168.10.50", dst="8.8.8.8", iface="igb1")},
            {"appname": "filterlog", "message": "5,,,1000000103,igb0,match,block,in"},
        ]
        r = self.post(records)
        self.assertEqual(r.json()["stored"], 3, r.json())
        self.assertEqual(r.json()["skip_reasons"], {
            "firewall passed it (not blocked)": 1,
            "outbound block (not an attack on this network)": 1,
            "blocked traffic from inside the network (not an attack from outside)": 1,
            "unreadable pfSense filterlog line": 1,
        })
        by_port = {row.payload["dest_port"]: row for row in self.rows()}
        self.assertEqual(sorted(by_port), [22, 445, 3389])
        ssh = by_port[22]
        self.assertEqual((ssh.event_type, ssh.severity, ssh.target), ("firewall_block", "low", "196.188.10.20"))
        self.assertEqual((ssh.payload["src_ip"], ssh.payload["proto"]), ("45.155.205.233", "tcp"))
        self.assertEqual(ssh.payload["attack_type"], "inbound TCP to port 22 (SSH)")
        self.assertEqual(by_port[3389].source, "pfsense.ipcom")
        self.assertEqual(by_port[3389].payload["src_ip"], "45.155.205.233")  # not the forwarder's source_ip

    def test_documentation_addresses_are_not_stored(self):
        # The format example in docs/operations.md: posting it must store nothing.
        example = [
            {"timestamp": "2026-12-09T10:15:42.123456+0300", "event_type": "alert", "host": "pfsense-ids",
             "src_ip": "198.51.100.23", "src_port": 51234, "dest_ip": "203.0.113.10", "dest_port": 1433, "proto": "TCP",
             "alert": {"signature_id": 2010935, "signature": "ET SCAN Suspicious inbound to MSSQL port 1433",
                       "category": "Potentially Bad Traffic", "severity": 2}},
            "<134>Dec  9 10:16:01 pfSense filterlog[4321]: 5,,,1000000103,igb0,match,block,in,4,0x0,,242,54321,0,none,6,tcp,40,"
            "198.51.100.23,203.0.113.10,49865,22,0,S,1234567,,1025,,",
        ]
        result = self.post(example).json()
        self.assertEqual((result["stored"], result["skip_reasons"]),
                         (0, {"documentation example address (not real traffic)": 2}))

    def test_ipv6_filterlog(self):
        line = "5,,,1000000103,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,40,2a06:4880::1,2001:db8:aa::10,40000,23,0,S,1,,64800,,"
        parsed = alert_ingest.parse_filterlog(line)
        self.assertEqual((parsed["src_ip"], parsed["dest_ip"], parsed["dest_port"]), ("2a06:4880::1", "2001:db8:aa::10", 23))
        self.assertEqual(parsed["attack_type"], "inbound TCP to port 23 (Telnet)")

    def test_generic_json_alerts(self):
        good = {"time": int((NOW - timedelta(minutes=1)).timestamp() * 1000), "source_ip": "45.155.205.233",
                "destination_ip": "196.188.10.20", "attack_type": "SSH brute force", "event_type": "ssh_bruteforce", "severity": "high"}
        r = self.post([good, {"source_ip": "45.155.205.233", "note": "no destination or type"}, 42])
        self.assertEqual((r.json()["stored"], r.json()["skipped"]), (1, 2))
        row = self.rows()[0]
        self.assertEqual((row.event_type, row.severity, row.target), ("ssh_bruteforce", "high", "196.188.10.20"))

    def test_body_shapes(self):
        ndjson = "\n".join(json.dumps(eve(minutes_ago=m)) for m in (1, 2)).encode()
        self.assertEqual(self.post(None, raw=ndjson, headers={"Content-Type": "application/x-ndjson"}).json()["stored"], 2)
        packed = gzip.compress(json.dumps([eve(minutes_ago=3)]).encode())
        self.assertEqual(self.post(None, raw=packed, headers={"Content-Encoding": "gzip"}).json()["stored"], 1)
        self.assertEqual(self.post({"sensor": "edge-ids", "alerts": [eve(minutes_ago=4)]}).json()["stored"], 1)
        self.assertEqual(self.post(eve(minutes_ago=6), sensor="dmz-ids").json()["stored"], 1)
        # Newest first: 1, 2 and 3 minutes ago from the sensor's own "host", then 4 and 6 from the given names.
        self.assertEqual([row.source for row in self.rows()], ["pfsense-ids"] * 3 + ["edge-ids", "dmz-ids"])


class SafetyTests(IngestTestCase):
    def test_alerts_open_no_incident_and_queue_no_scan(self):
        db = self.Session()
        db.add(MonitoringRule(name="scan on IDS", event_source="pfsense-ids", event_type="ids_alert", tool="openvas", enabled=True))
        db.commit()
        db.close()
        self.assertEqual(self.post([eve(severity=1, minutes_ago=m) for m in range(1, 6)]).json()["stored"], 5)
        db = self.Session()
        try:
            self.assertEqual(db.query(SecurityIncident).count(), 0)
            self.assertEqual(db.query(Scan).count(), 0)
        finally:
            db.close()

    def test_the_single_event_endpoint_still_correlates(self):
        r = self.client.post("/operations/monitoring/events", headers={"X-API-Key": self.key},
                             json={"source": "siem", "event_type": "suspicious_login", "target": "196.188.10.20", "severity": "high"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["status"], "correlated")

    def test_retried_batches_are_not_stored_twice(self):
        batch = [eve(minutes_ago=m) for m in (1, 2, 3)]
        self.assertEqual(self.post(batch).json()["stored"], 3)
        second = self.post(batch + batch[:1]).json()
        self.assertEqual((second["stored"], second["duplicates"]), (0, 4))
        self.assertEqual(len(self.rows()), 3)

    def test_the_same_blocked_connection_is_counted_on_one_row(self):
        records = [{"appname": "filterlog", "timestamp": (NOW - timedelta(seconds=s)).isoformat(), "message": filterlog()}
                   for s in (30, 20, 10)]
        result = self.post(records).json()
        self.assertEqual((result["stored"], result["merged"]), (1, 2))
        [row] = self.rows()
        self.assertEqual(row.payload["count"], 3)
        self.assertLess(row.payload["first_seen"], row.payload["last_seen"])

    def test_size_record_and_rate_limits(self):
        with mock.patch.object(alert_ingest, "MAX_BODY_BYTES", 2000):
            self.assertEqual(self.post([eve(minutes_ago=m) for m in range(1, 10)]).status_code, 413)
            bomb = gzip.compress(b"[" + b" " * 100_000 + b"]")
            self.assertEqual(self.post(None, raw=bomb, headers={"Content-Encoding": "gzip"}).status_code, 413)
        with mock.patch.object(alert_ingest, "MAX_RECORDS", 2):
            self.assertEqual(self.post([eve(minutes_ago=m) for m in (1, 2, 3)]).status_code, 413)
        with mock.patch.object(alert_ingest, "RECORDS_PER_MINUTE", 3):
            self.assertEqual(self.post([eve(minutes_ago=m) for m in (1, 2)]).status_code, 200)
            refused = self.post([eve(minutes_ago=m) for m in (3, 4)])
            self.assertEqual(refused.status_code, 429)
            self.assertIn("Retry-After", refused.headers)
        self.assertEqual(self.post(None, raw=b"{not json").status_code, 400)
        self.assertEqual(self.post(None, raw=b"[]", headers={"Content-Encoding": "br"}).status_code, 415)

    def test_old_and_future_timestamps(self):
        old = eve(minutes_ago=60 * 24 * 400)
        future = eve(minutes_ago=-60 * 24)
        result = self.post([old, future]).json()
        self.assertEqual(result["skip_reasons"], {"older than the 365-day retention period": 1})
        row = self.rows()[0]
        stored = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=timezone.utc)
        self.assertLess(stored, datetime.now(timezone.utc) + timedelta(minutes=1))  # clamped to arrival time
        self.assertEqual(row.payload["timestamp"], future["timestamp"])  # the sensor's own value is kept

    def test_who_may_send(self):
        self.assertEqual(self.client.post(URL, json=[eve()]).status_code, 401)
        self.assertEqual(self.post([eve()], key=self.viewer_key).status_code, 403)
        self.assertEqual(self.client.post(URL, json=[eve()], headers=self._h("vic")).status_code, 403)
        self.assertEqual(self.client.post(URL, json=[eve()], headers=self._h("ana")).status_code, 200)

    def test_pruning_keeps_event_driven_records(self):
        db = self.Session()
        old = NOW - timedelta(days=400)
        db.add_all([
            MonitoringEvent(source="s", event_type="ids_alert", target="196.188.10.20", status="ingested", payload={}, created_at=old),
            MonitoringEvent(source="s", event_type="ids_alert", target="196.188.10.20", status="ingested", payload={},
                            created_at=NOW - timedelta(days=2)),
            MonitoringEvent(source="s", event_type="ids_alert", target="196.188.10.20", status="ingested", payload={},
                            created_at=NOW - timedelta(days=1)),
            MonitoringEvent(source="siem", event_type="login", target="x", status="correlated", payload={}, created_at=old),
        ])
        db.commit()
        with mock.patch.object(alert_ingest, "MAX_ROWS", 1):
            self.assertEqual(alert_ingest.prune(db, force=True), 2)
        left = sorted((e.status, e.created_at.date()) for e in db.query(MonitoringEvent).all())
        db.close()
        self.assertEqual(left, [("correlated", old.date()), ("ingested", (NOW - timedelta(days=1)).date())])


class AttackMapTests(IngestTestCase):
    """Done = ingested alerts appear in the country table of the destination's country."""

    def setUp(self):
        super().setUp()
        ca._dns_cache.clear()
        for p in (
            mock.patch.object(ltm, "home_location", return_value=dict(HOME)),
            mock.patch.object(ltm, "geolocate", side_effect=lambda ips: {ip: GEO[ip] for ip in ips if ip in GEO}),
            mock.patch.object(ltm, "country_victims", return_value=[]),
            mock.patch.object(ca, "_dns_lookup", return_value=None),
            mock.patch.dict(os.environ, {"PUBLIC_IP": "196.188.1.1"}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def table(self, cc):
        r = self.client.get(f"/threat-intelligence/live-map/country/{cc}/attacks", headers=self._h("root"))
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_ingested_alerts_reach_the_country_table(self):
        blocks = [{"appname": "filterlog", "hostname": "pfsense.ipcom", "timestamp": (NOW - timedelta(seconds=s)).isoformat(),
                   "message": filterlog()} for s in (40, 30, 20)]
        outbound = eve(signature="ET MALWARE Possible call-home", src="192.168.10.50", dst="41.90.10.10", minutes_ago=2)
        self.assertEqual(self.post([eve(minutes_ago=3), outbound] + blocks).json()["stored"], 3)

        et = self.table("ET")
        by_type = {r["attack_type"]: r for r in et["attacks"]}
        self.assertEqual(set(by_type), {"IDS alert: ET SCAN Suspicious inbound to MSSQL port 1433",
                                        "Firewall block: inbound TCP to port 22 (SSH) (3 attempts)"})
        for row in et["attacks"]:
            self.assertEqual((row["source_ip"], row["source_country"]), ("45.155.205.233", "The Netherlands"))
            self.assertEqual(row["destination_ip"], "196.188.10.20")
            self.assertEqual(row["data_source"], "monitoring")
        self.assertEqual(by_type["Firewall block: inbound TCP to port 22 (SSH) (3 attempts)"]["data_source_label"],
                         "pfsense.ipcom (sent to this console)")
        self.assertIn("1 outbound from your network left out", et["sources"][0]["note"])
        # The call-home went to Kenya, but nothing in Kenya was attacked.
        self.assertEqual(self.table("KE")["attacks"], [])


class ParsingTests(unittest.TestCase):
    def test_timestamps(self):
        self.assertEqual(alert_ingest._when({"timestamp": "2026-12-09T10:15:42.123456+0300"}).isoformat(),
                         "2026-12-09T10:15:42.123456+03:00")
        self.assertEqual(alert_ingest._when({"@timestamp": "2026-12-09T07:15:42Z"}).utcoffset(), timedelta(0))
        self.assertEqual(alert_ingest._when({"time": 1765264542}).year, 2025)
        self.assertIsNone(alert_ingest._when({"timestamp": "yesterday"}))

    def test_oversized_records_are_trimmed(self):
        rec = eve(http={"url": "/" + "a" * 40_000}, extra_blob="b" * 30_000)
        kept = alert_ingest._trim(rec)
        self.assertLessEqual(len(json.dumps(kept)), alert_ingest.MAX_PAYLOAD_BYTES)
        self.assertTrue(kept["_truncated"])
        self.assertEqual(kept["alert"]["signature"], rec["alert"]["signature"])
        self.assertEqual(kept["src_ip"], "45.155.205.233")


if __name__ == "__main__":
    unittest.main()
