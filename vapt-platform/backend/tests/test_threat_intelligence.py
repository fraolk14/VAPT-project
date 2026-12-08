import os
import unittest
from unittest.mock import patch

from app.services.cve_lookup import lookup_cve_for_service
from app.services.threat_intelligence import _infer_company_name, _lookup_company_from_rdap, fetch_abusech_events


class ThreatIntelligenceTests(unittest.TestCase):
    def test_lookup_cve_for_service_does_not_tag_from_keyword_search(self):
        # A keyword hit for "nginx" doesn't mean this host's nginx is vulnerable, so no CVE is attached,
        # and nothing is looked up: version CVEs come from version_cves (NVD by exact CPE).
        with patch("requests.get") as mock_get, patch("requests.request") as mock_request:
            result = lookup_cve_for_service("nginx")
        mock_get.assert_not_called()
        mock_request.assert_not_called()
        self.assertIsNone(result["cve_id"])
        self.assertIsNone(result["severity"])
        mock_get.assert_not_called()

    def test_infer_company_name_prefers_rdap_registrant(self):
        _lookup_company_from_rdap.cache_clear()
        with patch("app.services.threat_intelligence.requests.get") as mock_get:
            mock_get.return_value.raise_for_status.return_value = None
            mock_get.return_value.json.return_value = {
                "entities": [{"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["org", {}, "text", "Example Corp"]]]}]
            }

            company_name = _infer_company_name("api.example.com", "United States")

        self.assertEqual(company_name, "Example Corp")
        self.assertTrue(mock_get.call_args.args[0].startswith("https://rdap.org/domain/"))
        _lookup_company_from_rdap.cache_clear()

    def test_infer_company_name_falls_back_to_the_domain(self):
        _lookup_company_from_rdap.cache_clear()
        with patch("app.services.threat_intelligence.requests.get", side_effect=OSError("offline")):
            self.assertEqual(_infer_company_name("api.example.com", "United States"), "Example")
        _lookup_company_from_rdap.cache_clear()

    def test_fetch_abusech_events_uses_configured_key_and_endpoint(self):
        from app.services.threat_intelligence import clear_feed_cache

        clear_feed_cache()
        self.addCleanup(clear_feed_cache)
        env = {"ABUSECH_API_KEY": "test-key", "ABUSECH_FEED_URL": "https://example.test/feed", "ABUSECH_VERIFY_SSL": "false"}
        with patch.dict(os.environ, env), patch("app.services.threat_intelligence.requests.post") as mock_post:
            mock_post.return_value.raise_for_status.return_value = None
            mock_post.return_value.json.return_value = {"query_status": "ok", "data": [
                {"sha256_hash": "ab" * 32, "file_type": "exe", "file_name": "x.exe", "signature": "AgentTesla",
                 "first_seen": "2026-12-07 10:00:00", "tags": ["AgentTesla", "exe"]}]}

            status, events = fetch_abusech_events(limit=1)
            again = fetch_abusech_events(limit=1)  # served from the cache

        self.assertEqual(status, "connected")
        self.assertEqual(again, (status, events))
        self.assertEqual(events[0]["name"], "AgentTesla")
        self.assertIn("bazaar.abuse.ch/sample/", events[0]["url"])
        mock_post.assert_called_once()
        call_args = mock_post.call_args
        self.assertEqual(call_args.kwargs["headers"]["Auth-Key"], "test-key")
        self.assertEqual(call_args.kwargs["data"], {"query": "get_recent", "selector": "100"})  # form data
        self.assertFalse(call_args.kwargs["verify"])
        self.assertEqual(call_args.args[0], "https://example.test/feed/")

    def test_abusech_feeds_need_a_key_and_failures_are_cached(self):
        from app.services import threat_intelligence as ti

        ti.clear_feed_cache()
        self.addCleanup(ti.clear_feed_cache)
        with patch.dict(os.environ, {"ABUSECH_API_KEY": ""}), patch("app.services.threat_intelligence.requests") as req:
            self.assertEqual(ti.fetch_abusech_events(), ("not_configured", []))
            self.assertEqual(ti.fetch_urlhaus_recent(), ("not_configured", []))
            self.assertEqual(ti.fetch_threatfox_recent(), ("not_configured", []))
            req.get.assert_not_called()
            req.post.assert_not_called()
        ti.clear_feed_cache()
        with patch.dict(os.environ, {"ABUSECH_API_KEY": "k"}),                 patch("app.services.threat_intelligence.requests.get", side_effect=OSError("offline")) as get:
            self.assertEqual(ti.fetch_urlhaus_recent(), ("unavailable", []))
            self.assertEqual(ti.fetch_urlhaus_recent(), ("unavailable", []))
            get.assert_called_once()  # the failure is remembered instead of retried on every page load

    def test_urlhaus_api_rows_keep_the_csv_field_names(self):
        from app.services import threat_intelligence as ti

        ti.clear_feed_cache()
        self.addCleanup(ti.clear_feed_cache)
        with patch.dict(os.environ, {"ABUSECH_API_KEY": "k"}),                 patch("app.services.threat_intelligence.requests.get") as get:
            get.return_value.raise_for_status.return_value = None
            get.return_value.json.return_value = {"query_status": "ok", "urls": [{
                "id": "9", "urlhaus_reference": "https://urlhaus.abuse.ch/url/9/", "url": "http://bad.example/x",
                "url_status": "online", "host": "bad.example", "date_added": "2026-12-07 10:00:00 UTC",
                "threat": "malware_download", "tags": ["elf", "mirai"]}]}
            status, rows = ti.fetch_urlhaus_recent(limit=5)
        self.assertEqual(status, "connected")
        self.assertEqual(rows[0]["urlhaus_link"], "https://urlhaus.abuse.ch/url/9/")
        self.assertEqual((rows[0]["dateadded"], rows[0]["tags"]), ("2026-12-07 10:00:00 UTC", "elf,mirai"))
        self.assertEqual(get.call_args.kwargs["headers"]["Auth-Key"], "k")
        self.assertIn("urlhaus-api.abuse.ch/v1/urls/recent/limit/", get.call_args.args[0])

if __name__ == "__main__":
    unittest.main()
