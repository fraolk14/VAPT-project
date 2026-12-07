import unittest
from datetime import datetime, timedelta, timezone

from app.services import mail
from app.services.analytics import SLA_DAYS
from app.services.mail import FINDING_PRIORITY, build_finding_assignment_email

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


def _build(**overrides):
    fields = dict(
        username="alice",
        finding_title="OpenSSH user enumeration",
        severity="high",
        target="web01.example.test",
        details="Server banner shows OpenSSH 7.2p2.",
        finding_id="f-123",
        assigned_by="admin",
        port=22,
        protocol="tcp",
        service="ssh",
        cve_id="CVE-2016-6210",
        cvss_score=5.9,
        remediation="Upgrade OpenSSH to 7.3 or later.",
        detected_at=NOW - timedelta(days=2),
        now=NOW,
    )
    fields.update(overrides)
    return build_finding_assignment_email(**fields)


class AssignmentEmailTests(unittest.TestCase):
    def test_priority_days_match_dashboard_sla(self):
        for sev, days in SLA_DAYS.items():
            self.assertEqual(FINDING_PRIORITY[sev][1], days)

    def test_body_has_details_fix_and_priority(self):
        subject, body = _build()
        self.assertIn("P2", subject)
        self.assertIn("Assigned to alice: OpenSSH user enumeration", subject)
        self.assertTrue(subject.endswith("[#f-123]"))
        self.assertIn("fix by 2027-01-04", subject)  # detected 2026-12-05 + 30 days
        for text in (
            "Priority:   P2 - High",
            "28 day(s) left",
            "web01.example.test - port 22/tcp (ssh)",
            "CVE-2016-6210 (CVSS 5.9)",
            "Server banner shows OpenSSH 7.2p2.",
            "Upgrade OpenSSH to 7.3 or later.",
            "assigned to you by admin",
        ):
            self.assertIn(text, body)

    def test_explicit_sla_date_wins_and_overdue_is_flagged(self):
        _, body = _build(severity="critical", sla_due_at=NOW - timedelta(days=3))
        self.assertIn("P1 - Urgent", body)
        self.assertIn("OVERDUE by 3 day(s)", body)

    def test_info_findings_have_no_deadline(self):
        subject, body = _build(severity="info", cve_id=None, cvss_score=None)
        self.assertNotIn("fix by", subject)
        self.assertIn("No deadline", body)
        self.assertNotIn("Reference:", body)

    def test_link_uses_frontend_base_url(self):
        original = mail.FRONTEND_BASE_URL
        try:
            mail.FRONTEND_BASE_URL = "https://vap.example.test"
            _, body = _build()
            self.assertIn("https://vap.example.test/findings/f-123", body)
            mail.FRONTEND_BASE_URL = ""
            _, body = _build()
            self.assertNotIn("/findings/f-123", body)
        finally:
            mail.FRONTEND_BASE_URL = original

    def test_long_evidence_is_clipped(self):
        _, body = _build(details="x" * 5000)
        self.assertLess(len(body), 4500)
        self.assertIn("...", body)

    def test_same_title_different_findings_get_different_subjects(self):
        first, _ = _build(finding_id="e0d99a92-aaaa")
        second, _ = _build(finding_id="047b068c-bbbb")
        self.assertNotEqual(first, second)

    def test_message_has_display_name_and_own_message_id(self):
        sent = {}

        class FakeSMTP:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def starttls(self, **k):
                pass

            def login(self, *a):
                pass

            def send_message(self, msg):
                sent["msg"] = msg

        from unittest import mock

        with mock.patch.object(mail.smtplib, "SMTP", FakeSMTP), mock.patch.object(mail, "SMTP_PORT", 587), \
                mock.patch.object(mail, "EMAIL_FROM", "sender@example.test"), \
                mock.patch.object(mail, "EMAIL_FROM_NAME", "VAP Notifications"):
            mail.send_email(to_address="fraolk@example.test", subject="s", body="b")
        msg = sent["msg"]
        self.assertEqual(msg["From"], "VAP Notifications <sender@example.test>")
        self.assertEqual(msg["To"], "fraolk@example.test")
        self.assertTrue(msg["Message-ID"].endswith("@example.test>"))

    def test_missing_remediation_has_fallback(self):
        _, body = _build(remediation=None)
        self.assertIn("No remediation guidance was recorded", body)


if __name__ == "__main__":
    unittest.main()
