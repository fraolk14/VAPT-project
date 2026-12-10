import hashlib
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base, get_db
from app.models.agent import AgentDevice, AgentEnrollmentToken
from app.models.asset import Asset
from app.routers import agent as agent_router
from app.routers import auth as auth_router
from tests.auth_testkit import add_user, make_client

PW = "Correct-Horse-42!"


class EnrollmentTokenTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(
            auth_router.router, agent_router.router,
            extra_tables=["agent_devices", "agent_enrollment_tokens", "assets"],
        )
        add_user(self.Session, "root", role="admin")
        token = self.client.post("/auth/login", data={"username": "root", "password": PW}).json()["access_token"]
        self.headers = {"Authorization": f"Bearer {token}"}

    def test_tokens_are_stored_hashed_and_single_use(self):
        raw = self.client.post("/agent/tokens/generate", json={"ttl_hours": 2}, headers=self.headers).json()["token"]
        db = self.Session()
        stored = db.query(AgentEnrollmentToken).one().token
        db.close()
        self.assertNotIn(raw, stored)
        self.assertTrue(stored.startswith("sha256:"))
        first = self.client.post("/agent/enroll", json={"token": raw, "hostname": "pc-01"})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertTrue(first.json()["agent_key"])
        second = self.client.post("/agent/enroll", json={"token": raw, "hostname": "pc-02"})
        self.assertEqual(second.status_code, 400)

    def test_enrollment_records_the_address_the_agent_reports(self):
        raw = self.client.post("/agent/tokens/generate", json={"ttl_hours": 2}, headers=self.headers).json()["token"]
        # Through Docker the console sees the gateway (172.18.0.1); the agent reports its own addresses.
        r = self.client.post("/agent/enroll", headers={"X-Forwarded-For": "172.18.0.1"},
                             json={"token": raw, "hostname": "pc-03", "ip_addresses": ["172.31.16.1", "192.168.10.219"]})
        self.assertEqual(r.status_code, 200, r.text)
        db = self.Session()
        device_ip, asset_ip = db.query(AgentDevice).one().ip_address, db.query(Asset).one().ip_address
        db.close()
        self.assertEqual((device_ip, asset_ip), ("192.168.10.219", "192.168.10.219"))

    def test_older_agents_still_enroll(self):
        raw = self.client.post("/agent/tokens/generate", json={"ttl_hours": 2}, headers=self.headers).json()["token"]
        r = self.client.post("/agent/enroll", json={"token": raw, "hostname": "pc-04", "ip_addresses": None})
        self.assertEqual(r.status_code, 200, r.text)

    def test_check_ins_with_empty_go_lists_are_accepted(self):
        """A Go agent sends an empty list as null; on Windows 11 without wmic, installed_patches always was."""
        payload = agent_router.CheckinRequest(
            agent_id="dev", collected_at="2026-12-09T10:54:00Z",
            asset={"hostname": "pc", "installed_patches": None, "ip_addresses": ["192.168.10.219"], "mac_addresses": None},
            software_inventory=None, misconfigurations=None, shadow_it_flags=None,
        )
        self.assertEqual((payload.asset.installed_patches, payload.asset.mac_addresses, payload.software_inventory), ([], [], []))
        self.assertEqual(agent_router.get_preferred_physical_ip(payload.asset.ip_addresses, "172.18.0.1"), "192.168.10.219")

    def test_stored_hash_cannot_be_used_as_token(self):
        self.client.post("/agent/tokens/generate", json={"ttl_hours": 2}, headers=self.headers)
        db = self.Session()
        stored = db.query(AgentEnrollmentToken).one().token
        db.close()
        self.assertEqual(self.client.post("/agent/enroll", json={"token": stored, "hostname": "pc"}).status_code, 400)


class TokenUseLimitTests(unittest.TestCase):
    """One install script carries one token, so a token may enroll as many PCs as the admin allows."""

    def setUp(self):
        self.client, self.Session = make_client(
            auth_router.router, agent_router.router,
            extra_tables=["agent_devices", "agent_enrollment_tokens", "assets"],
        )
        add_user(self.Session, "root", role="admin")
        token = self.client.post("/auth/login", data={"username": "root", "password": PW}).json()["access_token"]
        self.headers = {"Authorization": f"Bearer {token}"}

    def generate(self, **body):
        r = self.client.post("/agent/tokens/generate", json={"ttl_hours": 2, **body}, headers=self.headers)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def enroll(self, raw, hostname, **extra):
        return self.client.post("/agent/enroll", json={"token": raw, "hostname": hostname, **extra})

    def check(self, **body):
        r = self.client.post("/agent/tokens/check", json=body)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def stored_counts(self):
        db = self.Session()
        entry = db.query(AgentEnrollmentToken).one()
        counts = (entry.use_count, entry.max_uses, entry.is_used)
        db.close()
        return counts

    def test_a_token_enrolls_up_to_its_limit(self):
        token = self.generate(max_uses=3)
        self.assertEqual((token["max_uses"], token["uses_left"]), (3, 3))
        for n in range(3):
            r = self.enroll(token["token"], f"pc-{n}")
            self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.stored_counts(), (3, 3, True))
        refused = self.enroll(token["token"], "pc-4")
        self.assertEqual(refused.status_code, 400)
        self.assertIn("already enrolled the 3 PCs it allows", refused.json()["detail"])
        db = self.Session()
        self.assertEqual(db.query(AgentDevice).count(), 3)
        db.close()

    def test_single_use_stays_the_default(self):
        token = self.generate()
        self.assertEqual((token["max_uses"], token["uses_left"]), (1, 1))
        self.assertEqual(self.enroll(token["token"], "pc-1").status_code, 200)
        refused = self.enroll(token["token"], "pc-2")
        self.assertEqual(refused.status_code, 400)
        self.assertIn("already enrolled the 1 PC it allows", refused.json()["detail"])
        self.assertEqual(self.stored_counts(), (1, 1, True))

    def test_the_number_of_pcs_is_capped(self):
        for bad in (0, -1, agent_router.MAX_TOKEN_USES + 1):
            r = self.client.post("/agent/tokens/generate", json={"ttl_hours": 2, "max_uses": bad}, headers=self.headers)
            self.assertEqual(r.status_code, 422, bad)
        self.assertEqual(self.generate(max_uses=agent_router.MAX_TOKEN_USES)["uses_left"], 1000)

    def test_an_expired_token_enrolls_nothing(self):
        token = self.generate(max_uses=5)
        db = self.Session()
        db.query(AgentEnrollmentToken).one().expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
        db.close()
        refused = self.enroll(token["token"], "pc-1")
        self.assertEqual(refused.status_code, 400)
        self.assertIn("expired", refused.json()["detail"])
        self.assertEqual(self.stored_counts()[0], 0)

    def test_checking_a_token_uses_nothing(self):
        token = self.generate(max_uses=2)
        raw = token["token"]
        digest = hashlib.sha256(raw.encode()).hexdigest()
        for _ in range(3):
            by_token, by_hash = self.check(token=raw), self.check(token_sha256=digest.upper())
            self.assertEqual(by_token, by_hash)
            self.assertTrue(by_token["can_enroll"])
            self.assertEqual((by_token["status"], by_token["uses_left"], by_token["max_uses"]), ("ok", 2, 2))
            self.assertTrue(by_token["expires_at"])
        self.assertEqual(self.stored_counts(), (0, 2, False))

        self.assertEqual(self.enroll(raw, "pc-1").status_code, 200)
        self.assertEqual(self.check(token_sha256=digest)["uses_left"], 1)
        self.assertEqual(self.enroll(raw, "pc-2").status_code, 200)
        used_up = self.check(token_sha256=digest)
        self.assertFalse(used_up["can_enroll"])
        self.assertEqual((used_up["status"], used_up["uses_left"]), ("used_up", 0))
        self.assertIn("already enrolled the 2 PCs", used_up["message"])

        unknown = self.check(token="vap_tok_" + "0" * 32)
        self.assertEqual((unknown["can_enroll"], unknown["status"], unknown["uses_left"]), (False, "unknown", None))
        # The stored value is "sha256:<hex>"; presenting it as the token is not the token.
        db = self.Session()
        stored = db.query(AgentEnrollmentToken).one().token
        db.close()
        self.assertEqual(self.check(token=stored)["status"], "unknown")
        self.assertEqual(self.client.post("/agent/tokens/check", json={}).status_code, 422)
        self.assertEqual(self.client.post("/agent/tokens/check", json={"token_sha256": "not-hex"}).status_code, 422)

    def test_a_check_reports_an_expired_token(self):
        raw = self.generate(max_uses=4)["token"]
        db = self.Session()
        db.query(AgentEnrollmentToken).one().expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        db.commit()
        db.close()
        expired = self.check(token=raw)
        self.assertEqual((expired["can_enroll"], expired["status"], expired["uses_left"]), (False, "expired", 4))

    def test_a_refused_enrollment_does_not_use_the_token(self):
        raw = self.generate(max_uses=2)["token"]
        self.assertEqual(self.enroll(raw, "pc-1", hardware_id="HW-1").status_code, 200)
        again = self.enroll(raw, "pc-1", hardware_id="HW-1")  # this PC is already enrolled
        self.assertEqual(again.status_code, 409)
        self.assertEqual(self.check(token=raw)["uses_left"], 1)
        self.assertEqual(self.enroll(raw, "pc-2", hardware_id="HW-2").status_code, 200)

    def test_a_check_reports_this_pcs_enrollment(self):
        """The install script stops before removing anything when the console has this PC already."""
        raw = self.generate(max_uses=3)["token"]
        self.assertIsNone(self.check(token=raw, hostname="PC-7")["device_status"])
        device_id = self.enroll(raw, "PC-7", hardware_id="PC-7").json()["device_id"]

        by_name = self.check(token=raw, hostname="pc-7")  # Windows host names ignore case
        self.assertEqual((by_name["device_status"], by_name["device_id"]), ("active", device_id))
        renamed = self.check(token=raw, hostname="PC-7-RENAMED", device_id=device_id)  # its own DeviceID wins
        self.assertEqual((renamed["device_status"], renamed["device_id"]), ("active", device_id))
        self.assertEqual(self.check(token=raw, hostname="PC-8")["device_status"], None)
        self.assertEqual(self.check(token=raw)["uses_left"], 2)  # checking used nothing
        # Enrollment matches the host name the same way, so the check and the refusal agree.
        self.assertEqual(self.enroll(raw, "pc-7", hardware_id="pc-7").status_code, 409)

        self.client.post(f"/agent/devices/{device_id}/revoke", headers=self.headers)
        self.assertEqual(self.check(token=raw, hostname="PC-7")["device_status"], "revoked")
        self.client.delete(f"/agent/devices/{device_id}", headers=self.headers)
        gone = self.check(token=raw, hostname="PC-7", device_id=device_id)
        self.assertEqual((gone["device_status"], gone["device_id"]), (None, None))

    def test_an_enrolled_pc_is_recognised_after_its_token_is_used_up(self):
        raw = self.generate()["token"]
        device_id = self.enroll(raw, "PC-9", hardware_id="PC-9").json()["device_id"]
        later = self.check(token=raw, hostname="PC-9", device_id=device_id)
        self.assertEqual((later["can_enroll"], later["status"]), (False, "used_up"))
        self.assertEqual((later["device_status"], later["device_id"]), ("active", device_id))

    def test_an_unknown_token_learns_nothing_about_devices(self):
        raw = self.generate()["token"]
        device_id = self.enroll(raw, "PC-1", hardware_id="PC-1").json()["device_id"]
        unknown = self.check(token="vap_tok_" + "0" * 32, hostname="PC-1", device_id=device_id)
        self.assertEqual((unknown["status"], unknown["device_status"], unknown["device_id"]), ("unknown", None, None))


def _client_on(engine):
    """The agent router on its own database engine (one connection per request, unlike make_client)."""
    import app.models  # noqa: F401  (every table, so foreign keys resolve)

    tables, seen = [], set()

    def with_referenced(name):  # Postgres needs the tables a foreign key points to
        if name in seen:
            return
        seen.add(name)
        for fk in Base.metadata.tables[name].foreign_keys:
            with_referenced(fk.column.table.name)
        tables.append(Base.metadata.tables[name])

    for name in ("assets", "agent_devices", "agent_enrollment_tokens"):
        with_referenced(name)
    Base.metadata.drop_all(engine, tables=tables)
    Base.metadata.create_all(engine, tables=tables)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = FastAPI()
    app.include_router(agent_router.router)

    def _db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _db
    return TestClient(app), Session


def _add_token(Session, raw, max_uses):
    db = Session()
    db.add(AgentEnrollmentToken(token=agent_router.stored_enrollment_token(raw), max_uses=max_uses, use_count=0,
                                is_used=False, expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
    db.commit()
    db.close()


def _enroll_in_parallel(client, raw, count):
    results = [None] * count
    start = threading.Barrier(count)

    def run(n):
        start.wait(timeout=30)
        results[n] = client.post("/agent/enroll", json={"token": raw, "hostname": f"pc-{n:02d}"}).status_code

    threads = [threading.Thread(target=run, args=(n,)) for n in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    return results


class ConcurrentEnrollmentTests(unittest.TestCase):
    def test_enrollments_that_all_saw_a_use_left_cannot_exceed_the_limit(self):
        """The worst race: every enrollment reads the token before any of them counts its use (what the
        row lock prevents on Postgres; SQLite has no row locks). Only max_uses of them get through."""
        raw, count = "vap_tok_" + "c" * 32, 5
        with tempfile.TemporaryDirectory() as tmp:
            engine = create_engine(f"sqlite:///{os.path.join(tmp, 'race.db')}",
                                   connect_args={"check_same_thread": False, "timeout": 30})
            client, Session = _client_on(engine)
            _add_token(Session, raw, max_uses=2)

            all_read = threading.Barrier(count)
            original = agent_router._count_token_use

            def count_after_all_read(db, entry):
                all_read.wait(timeout=30)  # every request has read the token and found a use left
                return original(db, entry)

            with mock.patch.object(agent_router, "_count_token_use", side_effect=count_after_all_read):
                results = _enroll_in_parallel(client, raw, count)
            db = Session()
            entry = db.query(AgentEnrollmentToken).one()
            counts = (entry.use_count, entry.is_used, db.query(AgentDevice).count())
            db.close()
            engine.dispose()
        self.assertEqual(sorted(results), [200, 200, 400, 400, 400])
        self.assertEqual(counts, (2, True, 2))


@unittest.skipUnless(os.getenv("VAPT_TEST_POSTGRES_URL"), "set VAPT_TEST_POSTGRES_URL to a scratch Postgres database")
class PostgresConcurrentEnrollmentTests(unittest.TestCase):
    """Real parallel enrollments against Postgres, where the token row is locked (FOR UPDATE).
    The tables used here are dropped and re-created: point it at a scratch database only."""

    def test_parallel_enrollments_never_exceed_the_limit(self):
        raw, count = "vap_tok_" + "d" * 32, 20
        engine = create_engine(os.environ["VAPT_TEST_POSTGRES_URL"], pool_size=count, max_overflow=0)
        client, Session = _client_on(engine)
        _add_token(Session, raw, max_uses=3)
        results = _enroll_in_parallel(client, raw, count)
        db = Session()
        entry = db.query(AgentEnrollmentToken).one()
        counts = (entry.use_count, entry.is_used, db.query(AgentDevice).count())
        db.close()
        engine.dispose()
        self.assertEqual(results.count(200), 3, results)
        self.assertEqual(results.count(400), count - 3, results)
        self.assertEqual(counts, (3, True, 3))



class InstallerScriptTests(unittest.TestCase):
    def setUp(self):
        self.client, _ = make_client(agent_router.router, extra_tables=["agent_devices", "agent_enrollment_tokens", "assets"])

    def test_script_verifies_binary_hash_and_pins_certificate(self):
        import os
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            binary = os.path.join(tmp, "vap-agent.exe")
            with open(binary, "wb") as handle:
                handle.write(b"MZ fake agent")
            with mock.patch.object(agent_router, "_agent_binary_path", return_value=binary),                     mock.patch.object(agent_router, "console_certificate_sha256", return_value="AB" * 32):
                agent_router._HASH_CACHE.clear()
                body = self.client.get("/agent/installer-script", params={
                    "token": "vap_tok_" + "a" * 32, "backend_url": "https://vap.example.test:18443"}).text
                plain = self.client.get("/agent/installer-script", params={
                    "backend_url": "http://vap.example.test:18080"}).text
                injected = self.client.get("/agent/installer-script", params={
                    "token": 'x"; Remove-Item C:\ -Recurse; "', "backend_url": 'https://a"; calc; "'}).text
        import hashlib
        self.assertIn(hashlib.sha256(b"MZ fake agent").hexdigest().upper(), body)
        self.assertIn("Get-FileHash", body)
        self.assertIn('$ServerCertSha256 = "' + "AB" * 32 + '"', body)
        self.assertIn("[VapCertPin]::Install", body)
        self.assertIn("icacls.exe", body)
        self.assertNotIn("[VapCertPin]::Install", plain)  # nothing to pin over HTTP
        self.assertIn("plain HTTP", plain)
        self.assertNotIn("Remove-Item C:", injected)
        self.assertNotIn("calc", injected)


CURRENT_AGENT = (b"MZ...VAP_AGENT_FEATURES=tls-pin;...build\tvcs.revision=2483e4e5351582152ef27b8f2aa435ee1c398920\n"
                 b"build\tvcs.time=2026-12-09T08:30:56Z\nbuild\tvcs.modified=false\n")
OUTDATED_AGENT = b"MZ...an agent built before certificate pinning..."


class ServedAgentTests(unittest.TestCase):
    """The console tells admins (and the install script) when the agent it hands out cannot enroll."""

    def setUp(self):
        import tempfile

        self.client, self.Session = make_client(
            auth_router.router, agent_router.router,
            extra_tables=["agent_devices", "agent_enrollment_tokens", "assets"],
        )
        add_user(self.Session, "root", role="admin")
        token = self.client.post("/auth/login", data={"username": "root", "password": PW}).json()["access_token"]
        self.headers = {"Authorization": f"Bearer {token}"}
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def serve(self, content):
        import os
        from unittest import mock

        binary = None
        if content is not None:
            binary = os.path.join(self.tmp.name, f"agent-{len(content)}.exe")
            with open(binary, "wb") as handle:
                handle.write(content)
        agent_router._HASH_CACHE.clear()
        agent_router._INFO_CACHE.clear()
        patches = [mock.patch.object(agent_router, "_agent_binary_path", return_value=binary),
                   mock.patch.object(agent_router, "console_certificate_sha256", return_value="C4" * 32)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_enrollment_info_for_a_current_agent(self):
        self.serve(CURRENT_AGENT)
        info = self.client.get("/agent/enrollment-info", headers=self.headers).json()
        self.assertEqual(info["console_cert_sha256"], "C4" * 32)
        self.assertTrue(info["agent"]["supports_tls_pin"])
        self.assertEqual(info["agent"]["features"], ["tls-pin"])
        self.assertEqual(info["agent"]["commit"], "2483e4e5351582152ef27b8f2aa435ee1c398920")
        self.assertEqual(info["agent"]["commit_time"], "2026-12-09T08:30:56Z")
        self.assertIs(info["agent"]["uncommitted_changes"], False)
        self.assertEqual(info["warnings"], [])
        self.assertEqual(self.client.get("/agent/enrollment-info").status_code, 401)  # admins only

    def test_enrollment_info_warns_about_an_outdated_or_missing_agent(self):
        self.serve(OUTDATED_AGENT)
        info = self.client.get("/agent/enrollment-info", headers=self.headers).json()
        self.assertFalse(info["agent"]["supports_tls_pin"])
        self.assertEqual(info["agent"]["features"], [])
        self.assertIn("out of date", info["warnings"][0])
        self.serve(None)
        info = self.client.get("/agent/enrollment-info", headers=self.headers).json()
        self.assertIsNone(info["agent"])
        self.assertIn("no agent to hand out", info["warnings"][0])

    def test_install_script_refuses_an_outdated_agent_and_cleans_up_old_installs(self):
        params = {"token": "vap_tok_" + "a" * 32, "backend_url": "https://vap.example.test:18443"}
        self.serve(OUTDATED_AGENT)
        outdated = self.client.get("/agent/installer-script", params=params).text
        self.assertIn('throw "The agent this console serves is out of date', outdated)
        self.serve(CURRENT_AGENT)
        current = self.client.get("/agent/installer-script", params=params).text
        self.assertNotIn("out of date", current)
        self.assertTrue(current.startswith("#Requires -RunAsAdministrator"))
        self.assertIn("& sc.exe delete VAPAgent", current)  # an earlier service, wherever its .exe was
        self.assertIn('Remove-Item -Path "HKLM:\\SOFTWARE\\VAP\\Agent"', current)
        self.assertLess(current.index("sc.exe delete"), current.index('Set-ItemProperty -Path $RegPath -Name "TLSPinSHA256"'))
        self.assertIn("SkipCertificateCheck", current)  # PowerShell 7 download, still SHA-256 checked
        self.assertIn('--url "$BackendUrl" --token "$EnrollmentToken"', current)
        # An elevated prompt starts in System32, so the script says to run it by its full path.
        self.assertIn('-File "$env:USERPROFILE\\Downloads\\install-agent.ps1"', current)
        self.assertNotIn("-File .\\install-agent.ps1", current)

    def test_install_script_without_a_token_stops_before_changing_anything(self):
        self.serve(CURRENT_AGENT)
        script = self.client.get("/agent/installer-script", params={"backend_url": "https://vap.example.test:18443"}).text
        self.assertIn('$EnrollmentToken = "PASTE_ENROLLMENT_TOKEN_HERE"', script)
        guard = script.index("if ($EnrollmentToken -notmatch '^vap_tok_[0-9a-f]{32}$')")
        self.assertIn("has no enrollment token", script[guard:guard + 300])
        self.assertLess(guard, script.index("sc.exe delete"))  # the old agent is kept until there is a token
        self.assertLess(guard, script.index("New-Item"))

    def test_install_script_checks_the_token_before_changing_anything(self):
        self.serve(CURRENT_AGENT)
        script = self.client.get("/agent/installer-script", params={
            "token": "vap_tok_" + "b" * 32, "backend_url": "https://vap.example.test:18443"}).text
        check = script.index('"$BackendUrl/api/agent/tokens/check"')
        # After the console's certificate is pinned (the check goes to the console) ...
        self.assertLess(script.index("[VapCertPin]::Install"), check)
        # ... and before the old agent is removed or anything is written.
        for change in ("sc.exe delete", 'Remove-Item -Path "HKLM:', "New-Item", "icacls.exe", "Invoke-WebRequest", '& "$ExePath" enroll'):
            self.assertLess(check, script.index(change), change)
        stop = script.index("if (-not $TokenCheck.can_enroll)")
        self.assertIn('throw "$($TokenCheck.message) Nothing was changed."', script[stop:stop + 120])
        self.assertIn("Nothing was changed.", script[check:script.index("if (-not $TokenCheck.can_enroll)")])  # unreachable console
        # Only the token's SHA-256 is sent to the check (PowerShell 7 skips the certificate pin there).
        self.assertIn("token_sha256 = $TokenSha256", script)
        self.assertNotIn("token = $EnrollmentToken", script)

    def test_install_script_stops_early_on_an_enrolled_pc(self):
        self.serve(CURRENT_AGENT)
        script = self.client.get("/agent/installer-script", params={
            "token": "vap_tok_" + "b" * 32, "backend_url": "https://vap.example.test:18443"}).text
        check = script.index('"$BackendUrl/api/agent/tokens/check"')
        cleanup = script.index("& sc.exe delete VAPAgent")
        # The PC's host name (what the agent enrolls as) and its current DeviceID are read, not changed.
        self.assertIn("$Hostname = [System.Net.Dns]::GetHostName()", script)
        self.assertLess(script.index('$LocalDeviceId = (Get-ItemProperty -Path "HKLM:\\SOFTWARE\\VAP\\Agent" -Name "DeviceID"'), check)
        self.assertIn("hostname = $Hostname; device_id = $LocalDeviceId", script)
        # Already enrolled here: exit 0 (a GPO startup script runs at every boot), even with a used-up token.
        enrolled = script.index('if ($TokenCheck.device_status -eq "active")')
        self.assertLess(check, enrolled)
        self.assertLess(enrolled, script.index("if (-not $TokenCheck.can_enroll)"))
        self.assertLess(script.index("exit 0", enrolled), cleanup)
        # Another active or a revoked record for this host name: stop with what to do.
        self.assertIn("revoke and then delete $($TokenCheck.device_id) on the Agents page", script[enrolled:cleanup])
        self.assertIn('if ($TokenCheck.device_status -eq "revoked")', script[enrolled:cleanup])
        self.assertEqual(script[enrolled:cleanup].count("Nothing was changed."), 3)
        self.assertEqual(script.count('$OldService = Get-Service'), 1)

    def test_install_script_updates_and_starts_the_agent_on_an_enrolled_pc(self):
        """Run again on an enrolled PC (e.g. a GPO startup script), the script keeps the enrollment but
        brings the agent up to date, makes it start with Windows, and starts it."""
        self.serve(CURRENT_AGENT)
        script = self.client.get("/agent/installer-script", params={
            "token": "vap_tok_" + "b" * 32, "backend_url": "https://vap.example.test:18443"}).text
        enrolled = script.index('if ($TokenCheck.device_status -eq "active")')
        branch = script[enrolled:script.index("exit 0", enrolled)]
        self.assertIn("-ne $ExpectedSha256", branch)
        self.assertIn("Install-VerifiedAgent $CurrentExe", branch)
        self.assertIn('& "$CurrentExe" install', branch)
        self.assertIn('Start-Service -Name "VAPAgent"', branch)
        self.assertNotIn("enroll --url", branch)  # the enrollment is kept
        # The function is defined after the token check (nothing is downloaded before it) and
        # before its first use; it verifies the download before replacing the running agent.
        defined = script.index("function Install-VerifiedAgent")
        self.assertLess(script.index('"$BackendUrl/api/agent/tokens/check"'), defined)
        self.assertLess(defined, enrolled)
        body = script[defined:script.index("\n}", defined)]
        self.assertLess(body.index("Get-FileHash"), body.index("Stop-Service"))
        self.assertLess(body.index("Stop-Service"), body.index("Move-Item"))
        # A fresh install uses the same verified download, and stops if the service cannot be installed.
        self.assertIn("Install-VerifiedAgent $ExePath", script)
        self.assertEqual(script.count("Invoke-WebRequest"), 1)
        self.assertIn("Installing the service failed", script)

    def test_a_localhost_console_hands_out_its_network_address(self):
        """Opened on localhost, the console would send every PC back to itself ("Unable to connect")."""
        self.serve(CURRENT_AGENT)
        lan = "https://192.168.10.219:18443"

        def script(backend_url):
            return self.client.get("/agent/installer-script", params={
                "token": "vap_tok_" + "b" * 32, "backend_url": backend_url}).text

        with mock.patch.dict(os.environ, {"AGENT_CONSOLE_URL": lan, "FRONTEND_BASE_URL": "https://localhost:18443"}):
            for local in ("https://localhost:18443", "https://127.0.0.1:18443", "https://[::1]:18443",
                          "https://vap.localhost:18443", ""):
                body = script(local)
                self.assertIn(f'$BackendUrl = "{lan}"', body, local)
                self.assertNotIn("only reaches the PC it runs on", body, local)
            # An address the admin opened the console by, which other PCs can reach, is kept.
            self.assertIn('$BackendUrl = "https://vap.example.test:18443"', script("https://vap.example.test:18443"))
            self.assertEqual(self.client.get("/agent/enrollment-info", headers=self.headers).json()["console_url"], lan)
        with mock.patch.dict(os.environ, {"AGENT_CONSOLE_URL": "", "FRONTEND_BASE_URL": "https://vapt.example.test"}):
            # Without AGENT_CONSOLE_URL, FRONTEND_BASE_URL serves when it is not localhost itself.
            self.assertIn('$BackendUrl = "https://vapt.example.test"', script("https://localhost:18443"))
        with mock.patch.dict(os.environ, {"AGENT_CONSOLE_URL": "", "FRONTEND_BASE_URL": "https://localhost:18443"}):
            body = script("https://localhost:18443")  # nothing better known: kept, with a warning first
            self.assertIn('$BackendUrl = "https://localhost:18443"', body)
            self.assertLess(body.index("only reaches the PC it runs on"), body.index("/api/agent/tokens/check"))
            self.assertIsNone(self.client.get("/agent/enrollment-info", headers=self.headers).json()["console_url"])

    def test_loopback_addresses(self):
        for url in ("https://localhost:18443", "http://LOCALHOST", "https://127.0.0.1:18443", "https://127.10.0.3",
                    "https://[::1]:18443", "https://app.localhost:18443"):
            self.assertTrue(agent_router.is_loopback_url(url), url)
        for url in ("https://192.168.10.219:18443", "https://localhost.example.com", "https://10.127.0.0.1", "", None,
                    "https://vap.example.test"):
            self.assertFalse(agent_router.is_loopback_url(url), url)

    def test_the_shipped_agent_can_pin_a_self_signed_console(self):
        """backend/bin/vap-agent.exe is what every console hands out: rebuild it (agent/build_agent.cmd)
        whenever the agent changes. An agent without tls-pin cannot enroll with a self-signed console."""
        import os

        shipped = os.path.join(os.path.dirname(__file__), "..", "bin", "vap-agent.exe")
        if not os.path.exists(shipped):
            self.skipTest("no agent binary in this checkout")
        with open(shipped, "rb") as handle:
            self.assertIn(b"VAP_AGENT_FEATURES=tls-pin", handle.read())


if __name__ == "__main__":
    unittest.main()
