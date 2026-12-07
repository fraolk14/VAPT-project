"""Findings list filters/paging, and streamed mobile uploads with a size cap."""
import asyncio
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app.models.notification  # noqa: F401
import app.models.scan  # noqa: F401
from app.models.asset import Asset
from app.models.finding import Finding
from app.models.scan import Scan
from app.routers import finding as finding_router
from app.services import mobile_analysis
from app.services.mobile_analysis import UploadRejected, save_mobile_upload
from tests.auth_testkit import make_client

TABLES = ["scans", "assets", "findings", "finding_comments", "false_positive_rules", "alert_rules", "notifications"]


class FindingPagingTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(finding_router.router, extra_tables=TABLES)
        db = self.Session()
        self.scan = Scan(scan_name="s", scan_type="web", tool="zap", target="https://a.example.com", status="completed")
        other = Scan(scan_name="t", scan_type="web", tool="zap", target="https://b.example.com", status="completed")
        db.add_all([self.scan, other])
        db.flush()
        asset = Asset(asset_name="a.example.com", hostname="a.example.com", asset_type="web")
        db.add(asset)
        db.flush()
        for i, (sev, status) in enumerate([("high", "open"), ("medium", "open"), ("low", "resolved"),
                                           ("critical", "open"), ("High", "in_progress")]):
            db.add(Finding(scan_id=self.scan.id, asset_id=asset.id, title=f"Issue {i}", category="web", source="zap",
                           status=status, port=443, protocol="tcp", state="open", severity=sev))
        db.add(Finding(scan_id=other.id, title="Elsewhere", category="web", source="zap", status="open", port=80,
                       protocol="tcp", state="open", severity="info"))
        db.commit()
        db.close()

    def test_default_returns_everything(self):
        r = self.client.get("/findings/")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(r.json()), 6)
        self.assertEqual(r.headers["X-Total-Count"], "6")

    def test_filters_and_paging(self):
        r = self.client.get("/findings/", params=[("status", "open"), ("status", "in_progress"), ("severity", "high")])
        self.assertEqual(sorted(f["title"] for f in r.json()), ["Issue 0", "Issue 4"])
        r = self.client.get("/findings/", params={"scan_id": str(self.scan.id), "limit": 2, "offset": 0})
        self.assertEqual(r.headers["X-Total-Count"], "5")
        first = [f["title"] for f in r.json()]
        self.assertEqual(first[0], "Issue 3")  # most severe first
        r = self.client.get("/findings/", params={"scan_id": str(self.scan.id), "limit": 2, "offset": 4})
        self.assertEqual(len(r.json()), 1)
        self.assertEqual(self.client.get("/findings/", params={"limit": 0}).status_code, 422)


class _Upload:
    def __init__(self, data: bytes, name="app.apk"):
        self.filename = name
        self._buf = io.BytesIO(data)

    async def read(self, size=-1):
        return self._buf.read(size)


class MobileUploadTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        patcher = mock.patch.object(mobile_analysis, "MOBILE_UPLOADS_DIR", self.dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.chunk = mock.patch.object(mobile_analysis, "UPLOAD_CHUNK", 1024)
        self.chunk.start()
        self.addCleanup(self.chunk.stop)

    def save(self, data, limit=10_000):
        return asyncio.run(save_mobile_upload(_Upload(data), limit))

    def test_streams_to_disk_and_hashes(self):
        data = b"PK" + b"x" * 5000
        meta = self.save(data)
        self.assertEqual(meta["file_size"], len(data))
        self.assertEqual(Path(meta["stored_file_path"]).read_bytes(), data)
        self.assertEqual(meta["platform"], "android")
        import hashlib
        self.assertEqual(meta["sha256"], hashlib.sha256(data).hexdigest())

    def test_rejections_leave_no_files(self):
        for data, status in ((b"", 400), (b"MZ" + b"x" * 100, 400), (b"PK" + b"x" * 20_000, 413)):
            with self.assertRaises(UploadRejected) as ctx:
                self.save(data)
            self.assertEqual(ctx.exception.status, status)
        self.assertEqual(list(self.dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
