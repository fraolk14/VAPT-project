import os
import unittest
from unittest.mock import patch

from app.services.cve_lookup import lookup_cve_for_service
from app.services.threat_intelligence import _infer_company_name, _lookup_company_from_rdap, fetch_abusech_events


class ThreatIntelligenceTests(unittest.TestCase):
    def test_lookup_cve_for_service_does_not_tag_from_keyword_search(self):
        # A keyword hit for "nginx" doesn't mean this host's nginx is vulnerable, so no CVE is attached.
        with patch("app.services.cve_lookup.requests.get") as mock_get:
            mock_get.return_value.raise_for_status.return_value = None
            mock_get.return_value.ok = True
            mock_get.return_value.json.return_value = {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-12345",
                            "metrics": {
                                "cvssMetricV31": [{"cvssData": {"baseScore": 8.1}}],
                            },
                        }
                    }
                ]
            }

            result = lookup_cve_for_service("nginx")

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
        os.environ["ABUSECH_API_KEY"] = "test-key"
        os.environ["ABUSECH_FEED_URL"] = "https://example.test/feed"
        os.environ["ABUSECH_VERIFY_SSL"] = "false"

        with patch("app.services.threat_intelligence.requests.post") as mock_post:
            mock_post.return_value.raise_for_status.return_value = None
            mock_post.return_value.json.return_value = {"data": [{"id": "1", "name": "Test event"}]}

            status, events = fetch_abusech_events(limit=1)

        self.assertEqual(status, "connected")
        self.assertEqual(events[0]["name"], "Test event")
        mock_post.assert_called_once()
        call_args = mock_post.call_args
        self.assertEqual(call_args.kwargs["headers"]["Authorization"], "test-key")
        self.assertEqual(call_args.kwargs["headers"]["Auth-Key"], "test-key")
        self.assertFalse(call_args.kwargs["verify"])
        self.assertEqual(call_args.args[0], "https://example.test/feed")


if __name__ == "__main__":
    unittest.main()
