import unittest
import uuid
from datetime import datetime, timezone

from app.models.finding import Finding
from app.services.reporting import export_findings_pdf, pdf_text


def _finding(**overrides):
    fields = dict(
        scan_id=uuid.uuid4(), title="XSS", category="web", source="zap", port=443, protocol="tcp", service="https",
        state="open", severity="high", cvss_score=7.1, evidence="x", remediation="Encode output.",
        compliance_map=[], finding_metadata={"target": "https://shop.example.test"}, detected_at=datetime.now(timezone.utc),
    )
    fields.update(overrides)
    return Finding(**fields)


class ReportMarkupTests(unittest.TestCase):
    def test_pdf_text_neutralises_reportlab_markup(self):
        out = pdf_text('<img src="file:///etc/passwd"/> <a href="https://evil.test">click</a> & <font size=99>x</font>')
        self.assertNotIn("<img", out)
        self.assertNotIn("<a ", out)
        self.assertNotIn("<font", out)
        self.assertIn("&amp;", out)

    def test_pdf_text_keeps_line_breaks_and_comparisons(self):
        self.assertEqual(pdf_text("a < b\nnext"), "a &lt; b<br/>next")

    def test_hostile_scanner_content_does_not_break_pdf_export(self):
        hostile = _finding(
            title='<img src="http://169.254.169.254/latest/meta-data" width="1" height="1"/>Stored XSS',
            remediation='<p>Ensure <font color="red">output</font> is encoded</p><a href="https://phish.test">Fix</a>',
            evidence="<script>alert(1)</script>",
        )
        pdf = export_findings_pdf([hostile], mode="technical")
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertNotIn(b"phish.test", pdf)


if __name__ == "__main__":
    unittest.main()
