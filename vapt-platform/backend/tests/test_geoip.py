"""Offline IP geolocation (DB-IP Lite / GeoLite2 .mmdb files) for the threat map, with ip-api.com as a fallback."""
import gzip
import os
import tempfile
import types
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

import requests

from app.services import geoip
from app.services import live_threat_map as ltm

CITY = {
    "8.8.8.8": {"country": {"iso_code": "US", "names": {"en": "United States"}}, "city": {"names": {"en": "Mountain View"}},
                "location": {"latitude": 37.4, "longitude": -122.1}},
    "1.1.1.1": {"country": {"iso_code": "AU", "names": {"en": "Australia"}}},  # no coordinates
}
ASN = {"8.8.8.8": {"autonomous_system_number": 15169, "autonomous_system_organization": "Google LLC"}}


class FakeReader:
    def __init__(self, rows, dbtype="DBIP-City-Lite"):
        self.rows, self.dbtype = rows, dbtype

    def get(self, ip):
        return self.rows.get(ip)

    def metadata(self):
        return types.SimpleNamespace(database_type=self.dbtype, build_epoch=1764547200)  # 2025-12-01

    def close(self):
        pass


class FakeResponse:
    def __init__(self, status, body=b"", drop_after=None):
        self.status_code, self.body, self.drop_after = status, body, drop_after

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))

    def iter_content(self, size):
        end = len(self.body) if self.drop_after is None else self.drop_after
        for i in range(0, end, 7):  # small chunks exercise the streaming path
            yield self.body[i:min(i + 7, end)]
        if self.drop_after is not None:  # what requests raises when the server closes the connection early
            raise requests.exceptions.ChunkedEncodingError("Connection broken: IncompleteRead")


class FakeSession:
    """Answers by month; a list of answers is served one per request (a retry gets the next one)."""

    def __init__(self, answers):
        self.answers, self.urls, self.ranges = answers, [], []

    def get(self, url, headers=None, **kwargs):
        self.urls.append(url)
        self.ranges.append((headers or {}).get("Range"))
        answer = self.answers[url.rsplit("-", 2)[-2] + "-" + url.rsplit("-", 2)[-1].split(".")[0]]
        return answer.pop(0) if isinstance(answer, list) else answer


class GeoTestCase(unittest.TestCase):
    def setUp(self):
        self._state = dict(geoip._state)
        self._listeners = list(geoip._listeners)
        self._online = dict(ltm._online_geo)
        self._feeds = dict(ltm._feed_status)
        self._cache = dict(ltm._cache)
        ltm._geo_cache.clear()

    def tearDown(self):
        geoip._state.clear(); geoip._state.update(self._state)
        geoip._listeners[:] = self._listeners
        ltm._online_geo.clear(); ltm._online_geo.update(self._online)
        ltm._feed_status.clear(); ltm._feed_status.update(self._feeds)
        ltm._cache.clear(); ltm._cache.update(self._cache)
        ltm._geo_cache.clear()

    def readers(self, city=CITY, asn=ASN, dbtype="DBIP-City-Lite"):
        found = {"city": FakeReader(city, dbtype) if city is not None else None, "asn": FakeReader(asn) if asn is not None else None}
        return mock.patch.object(geoip, "_reader", side_effect=lambda kind: found[kind])


class LookupTests(GeoTestCase):
    def test_lookup_shape(self):
        with self.readers():
            self.assertEqual(geoip.lookup("8.8.8.8"), {"country": "United States", "cc": "US", "city": "Mountain View",
                                                       "lat": 37.4, "lon": -122.1, "asn": "AS15169 Google LLC"})
            self.assertIsNone(geoip.lookup("1.1.1.1"))  # no coordinates
            for ip in ("10.0.0.1", "127.0.0.1", "not-an-ip", ""):
                self.assertIsNone(geoip.lookup(ip), ip)
        with self.readers(asn=None):
            self.assertEqual(geoip.lookup("8.8.8.8")["asn"], "")
        with self.readers(city=None):
            self.assertIsNone(geoip.lookup("8.8.8.8"))

    def test_status_carries_the_credit(self):
        with self.readers():
            s = geoip.status()
        self.assertEqual(s["status"], "connected")
        self.assertIn("IP Geolocation by DB-IP", s["detail"])
        with self.readers(dbtype="GeoLite2-City"), mock.patch.dict(os.environ, {"GEOIP_CITY_DB": "/data/GeoLite2-City.mmdb"}):
            self.assertIn("GeoLite2 data created by MaxMind", geoip.status()["detail"])
        with self.readers(city=None):
            self.assertEqual(geoip.status()["status"], "unavailable")  # tests run with GEOIP_DOWNLOAD=off


class ThreatMapTests(GeoTestCase):
    def test_local_database_needs_no_network(self):
        with self.readers(), mock.patch.object(ltm.requests, "post", side_effect=AssertionError("no online lookups")) as post:
            geo = ltm.geolocate(["8.8.8.8", "10.0.0.1", "1.1.1.1"])
            ltm._geo_status(len(geo))
        self.assertEqual(list(geo), ["8.8.8.8"])
        post.assert_not_called()
        self.assertEqual(ltm._feed_status["geoip"]["status"], "connected")
        self.assertIn("DB-IP", ltm._feed_status["geoip"]["detail"])

    def test_unreachable_ip_api_backs_off(self):
        ltm._online_geo.update(retry_at=0.0, error="")
        with self.readers(city=None, asn=None), \
                mock.patch.object(ltm.requests, "post", side_effect=requests.exceptions.ConnectTimeout("blocked")) as post:
            self.assertEqual(ltm.geolocate(["8.8.8.8"]), {})
            self.assertEqual(ltm.geolocate(["8.8.4.4"]), {})  # inside the back-off: not asked again
            self.assertEqual(post.call_count, 1)
            self.assertEqual(post.call_args.kwargs["timeout"], (4, 15))
            ltm._geo_status(0)
            self.assertIn("ip-api.com could not be reached (ConnectTimeout)", ltm._feed_status["geoip"]["detail"])
            ltm._online_geo["retry_at"] = 0.0
            ltm.geolocate(["8.8.4.4"])
            self.assertEqual(post.call_count, 2)

    def test_online_answers_are_used_until_the_database_arrives(self):
        ltm._online_geo.update(retry_at=0.0, error="")
        answer = mock.Mock(**{"json.return_value": [{"query": "8.8.8.8", "status": "success", "country": "United States",
                                                      "countryCode": "US", "city": "Ashburn", "lat": 39.0, "lon": -77.5,
                                                      "as": "AS15169 Google LLC"}]})
        with self.readers(city=None, asn=None), mock.patch.object(ltm.requests, "post", return_value=answer):
            self.assertEqual(ltm.geolocate(["8.8.8.8"])["8.8.8.8"]["city"], "Ashburn")
            ltm._geo_status(1)
        self.assertIn("ip-api.com (online lookups)", ltm._feed_status["geoip"]["detail"])
        with self.readers():  # the local database wins once it exists
            self.assertEqual(ltm.geolocate(["8.8.8.8"])["8.8.8.8"]["city"], "Mountain View")

    def test_new_database_rebuilds_the_map(self):
        ltm._cache.update(at=12345.0, data={"sources": []}, home=(12345.0, None))
        ltm._on_geoip_update()
        self.assertEqual(ltm._cache["at"], 0.0)
        self.assertNotIn("home", ltm._cache)  # a missing home location is looked up again
        self.assertIn(ltm._on_geoip_update, geoip._listeners)


class DownloadTests(GeoTestCase):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = mock.patch.dict(os.environ, {"GEOIP_DIR": self.dir.name, "GEOIP_DOWNLOAD_URL": "https://example.test/free"})
        env.start()
        self.addCleanup(env.stop)
        self.target = Path(self.dir.name) / "dbip-city-lite.mmdb"

    def test_months(self):
        self.assertEqual(geoip._months(date(2026, 1, 1)), ["2026-01", "2025-12"])
        self.assertEqual(geoip._months(date(2026, 12, 8)), ["2026-12", "2026-11"])

    def test_falls_back_to_last_month(self):
        session = FakeSession({"2026-12": FakeResponse(404), "2026-11": FakeResponse(200, gzip.compress(b"MMDB" * 100))})
        with mock.patch.object(geoip, "_months", return_value=["2026-12", "2026-11"]), \
                mock.patch.object(geoip, "_validate") as validate:
            path = geoip.download("city", session=session)
        self.assertEqual(session.urls, ["https://example.test/free/dbip-city-lite-2026-12.mmdb.gz",
                                        "https://example.test/free/dbip-city-lite-2026-11.mmdb.gz"])
        self.assertEqual(path, self.target)
        self.assertEqual(self.target.read_bytes(), b"MMDB" * 100)
        validate.assert_called_once()
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["dbip-city-lite.mmdb"])

    def test_resumes_after_a_dropped_connection(self):
        body = gzip.compress(os.urandom(3000) + b"MMDB" * 2000)
        session = FakeSession({"2026-12": [FakeResponse(200, body, drop_after=300),
                                           FakeResponse(206, body[300:], drop_after=1000),
                                           FakeResponse(206, body[1300:])]})
        with mock.patch.object(geoip, "_months", return_value=["2026-12"]), mock.patch.object(geoip, "_validate"), \
                mock.patch.object(geoip.time, "sleep") as sleep:
            geoip.download("city", session=session)
        self.assertEqual(session.ranges, [None, "bytes=300-", "bytes=1300-"])
        self.assertEqual(self.target.read_bytes(), gzip.decompress(body))
        self.assertEqual(sleep.call_count, 2)

    def test_server_ignoring_range_starts_over(self):
        raw = os.urandom(2000)  # random bytes do not compress, so the drop lands mid-file
        body = gzip.compress(raw)
        session = FakeSession({"2026-12": [FakeResponse(200, body, drop_after=100), FakeResponse(200, body)]})
        with mock.patch.object(geoip, "_months", return_value=["2026-12"]), mock.patch.object(geoip, "_validate"), \
                mock.patch.object(geoip.time, "sleep"):
            geoip.download("city", session=session)
        self.assertEqual(session.ranges, [None, "bytes=100-"])
        self.assertEqual(self.target.read_bytes(), raw)

    def test_gives_up_when_no_data_arrives(self):
        body = gzip.compress(os.urandom(2000))
        answers = [FakeResponse(200, body, drop_after=50)] + [FakeResponse(206, body[50:], drop_after=0) for _ in range(9)]
        session = FakeSession({"2026-12": answers})
        with mock.patch.object(geoip, "_months", return_value=["2026-12"]), mock.patch.object(geoip.time, "sleep"):
            with self.assertRaises(requests.exceptions.ChunkedEncodingError):
                geoip.download("city", session=session)
        self.assertEqual(len(session.urls), 1 + geoip.MAX_STALLED_RETRIES)
        self.assertEqual(os.listdir(self.dir.name), [])

    def test_bad_download_keeps_the_current_file(self):
        self.target.write_bytes(b"current")
        stale = Path(self.dir.name) / "dbip-city-lite.mmdb.999.part"
        stale.write_bytes(b"old crash leftovers")
        os.utime(stale, (0, 0))  # cleaned up once it is a day old
        truncated = gzip.compress(b"MMDB" * 1000)[:40]
        session = FakeSession({"2026-12": FakeResponse(200, truncated)})
        with mock.patch.object(geoip, "_months", return_value=["2026-12"]), mock.patch.object(geoip, "_validate"):
            with self.assertRaises(ValueError):
                geoip.download("city", session=session)
        self.assertEqual(self.target.read_bytes(), b"current")
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["dbip-city-lite.mmdb"])

    def test_oversized_download_is_refused(self):
        session = FakeSession({"2026-12": FakeResponse(200, gzip.compress(b"\0" * 5000))})
        with mock.patch.object(geoip, "_months", return_value=["2026-12"]), mock.patch.object(geoip, "MAX_FILE_BYTES", 1000):
            with self.assertRaises(ValueError):
                geoip.download("city", session=session)
        self.assertEqual(os.listdir(self.dir.name), [])

    def test_unreadable_or_empty_database_is_refused(self):
        bad = Path(self.dir.name) / "x.part"
        bad.write_bytes(b"junk")
        with mock.patch.object(geoip, "_open", side_effect=ValueError("not an mmdb")):
            with self.assertRaises(ValueError):
                geoip._validate(bad, "city")
        self.assertFalse(bad.exists())
        for kind, rows in (("city", CITY), ("asn", {})):
            bad.write_bytes(b"x")
            reader = FakeReader({"8.8.8.8": {"country": {"iso_code": "US"}}} if kind == "city" else rows)
            with mock.patch.object(geoip, "_open", return_value=reader), self.assertRaises(ValueError):
                geoip._validate(bad, kind)
            self.assertFalse(bad.exists())
        bad.write_bytes(b"x")
        with mock.patch.object(geoip, "_open", return_value=FakeReader(ASN)):
            geoip._validate(bad, "asn")  # a good file passes
        self.assertTrue(bad.exists())

    def test_needs_free_disk_space(self):
        with mock.patch.object(geoip.shutil, "disk_usage", return_value=types.SimpleNamespace(free=10 * 2**20)):
            with self.assertRaisesRegex(RuntimeError, "1 GB is needed"):
                geoip.download("city", session=FakeSession({}))

    def test_background_download_rules(self):
        geoip._state.update(checked=0.0, downloading=False, failed_at=0.0, error="")
        with mock.patch.object(geoip.threading, "Thread") as thread:
            geoip.ensure_async()  # GEOIP_DOWNLOAD=off in tests
            thread.assert_not_called()
            with mock.patch.dict(os.environ, {"GEOIP_DOWNLOAD": "on"}):
                geoip.ensure_async()
                self.assertEqual(thread.call_args.kwargs["args"], (["city", "asn"],))
                geoip.ensure_async()  # already downloading
                self.assertEqual(thread.call_count, 1)
                geoip._state.update(checked=0.0, downloading=False)
                with mock.patch.dict(os.environ, {"GEOIP_CITY_DB": "/x/city.mmdb", "GEOIP_ASN_DB": "/x/asn.mmdb"}):
                    geoip.ensure_async()  # own files configured: nothing to download
                self.assertEqual(thread.call_count, 1)
                geoip._state.update(checked=0.0, failed_at=geoip.time.time())
                geoip.ensure_async()  # failed recently: wait before trying again
                self.assertEqual(thread.call_count, 1)

    def test_download_result_reaches_listeners(self):
        listener = mock.Mock()
        geoip._listeners[:] = [listener]
        geoip._state.update(downloading=True, error="", failed_at=0.0)
        with mock.patch.object(geoip, "download"):
            geoip._download_all(["city", "asn"])
        listener.assert_called_once()
        self.assertFalse(geoip._state["downloading"])
        listener.reset_mock()
        with mock.patch.object(geoip, "download", side_effect=RuntimeError("offline")):
            geoip._download_all(["city"])
        listener.assert_not_called()
        self.assertIn("offline", geoip._state["error"])
        self.assertGreater(geoip._state["failed_at"], 0)


if __name__ == "__main__":
    unittest.main()
