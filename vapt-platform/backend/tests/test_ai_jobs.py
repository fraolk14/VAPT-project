"""AI remediation off the request path: background jobs, stored answers, a streamed and schema-bound local model."""
import json
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import app.models.ai  # noqa: F401  (register tables)
import app.models.notification  # noqa: F401
import app.models.scan  # noqa: F401
from app.models.ai import AIAnalysisCache, AIDecisionLog
from app.models.finding import Finding
from app.models.scan import Scan
from app.routers import ai as ai_router
from app.schemas.ai import AIRemediationResponse, AIRiskScoreResponse
from app.services import ai as ai_service
from app.services import ai_jobs
from app.services.security import get_current_user
from tests.auth_testkit import make_client

TABLES = ["scans", "assets", "findings", "ai_analysis_cache", "ai_decision_logs"]
REMEDIATION = {"remediation_steps": ["Set requirepass in redis.conf.", "Bind Redis to 127.0.0.1."], "patches": [],
               "configuration_fix": "requirepass <long random secret>"}


def _wait(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class FakeModel:
    """Stands in for _ollama_chat: reports progress like the real stream and counts calls."""

    def __init__(self, content, gate=None):
        self.content, self.gate, self.calls = content, gate, 0

    def __call__(self, messages, *, schema=None, text=False, temperature=0, max_tokens=1200, progress=None, time_budget=None):
        self.calls += 1
        self.time_budget = time_budget
        self.messages, self.schema, self.text = messages, schema, text
        report = progress or (lambda phase, tokens: None)
        report("reading", 0)
        if self.gate is not None:
            self.gate.wait(5)
        report("writing", 7)
        content = self.content if isinstance(self.content, str) else json.dumps(self.content)
        return "qwen3:test", {"choices": [{"message": {"content": content}}]}


class JobQueueTests(unittest.TestCase):
    def setUp(self):
        ai_jobs.reset_for_tests()

    def test_identical_analysis_is_joined_not_repeated(self):
        gate, calls = threading.Event(), []

        def run(progress):
            calls.append(1)
            progress("writing", 3)
            gate.wait(5)
            return {"ok": True}

        first = ai_jobs.submit(cache_key="k", actor="ana", finding_id="f1", analysis_type="remediation", run=run)
        second = ai_jobs.submit(cache_key="k", actor="ben", finding_id="f1", analysis_type="remediation", run=run)
        self.assertEqual(first["job_id"], second["job_id"])
        self.assertTrue(_wait(lambda: ai_jobs.get(first["job_id"], "ana")["phase"] == "writing"))
        self.assertEqual(ai_jobs.get(first["job_id"], "ana")["tokens"], 3)
        self.assertEqual(set(ai_jobs.active_for("f1", "ben")), {"remediation"})
        gate.set()
        self.assertTrue(_wait(lambda: ai_jobs.get(first["job_id"], "ben")["status"] == "done"))
        self.assertEqual(ai_jobs.get(first["job_id"], "ben")["result"], {"ok": True})
        self.assertEqual(len(calls), 1)
        self.assertEqual(ai_jobs.active_for("f1", "ana"), {})

    def test_only_the_people_waiting_for_a_job_can_read_it(self):
        job = ai_jobs.submit(cache_key="k2", actor="ana", finding_id="f", analysis_type="explain", run=lambda p: {})
        self.assertIsNotNone(ai_jobs.get(job["job_id"], "ana"))
        self.assertIsNone(ai_jobs.get(job["job_id"], "mallory"))
        self.assertIsNone(ai_jobs.get("no-such-job", "ana"))

    def test_queue_position_and_errors(self):
        gate = threading.Event()
        blocker = ai_jobs.submit(cache_key="a", actor="ana", finding_id="f", analysis_type="explain",
                                 run=lambda p: gate.wait(5) and {})
        self.assertTrue(_wait(lambda: ai_jobs.get(blocker["job_id"], "ana")["status"] == "running"))

        def limited(progress):
            raise RuntimeError("AI rate limit exceeded for this actor.")

        queued = ai_jobs.submit(cache_key="b", actor="ana", finding_id="f", analysis_type="risk-score", run=limited)
        self.assertEqual(queued["status"], "queued")
        self.assertEqual(queued["ahead"], 1)
        crashing = ai_jobs.submit(cache_key="c", actor="ana", finding_id="f", analysis_type="threat-intel",
                                  run=lambda p: {}["missing"])
        gate.set()
        self.assertTrue(_wait(lambda: ai_jobs.get(crashing["job_id"], "ana")["status"] == "error"))
        limited_job = ai_jobs.get(queued["job_id"], "ana")
        self.assertEqual((limited_job["status"], limited_job["error_status"]), ("error", 429))
        self.assertEqual(ai_jobs.get(crashing["job_id"], "ana")["error_status"], 500)


class RouterTests(unittest.TestCase):
    def setUp(self):
        ai_jobs.reset_for_tests()
        ai_service._rate_limit_bucket.clear()
        self.client, self.Session = make_client(ai_router.router, extra_tables=TABLES)
        self.user = SimpleNamespace(username="ana", role="analyst", is_active=True, tenant_id="default")
        self.client.app.dependency_overrides[get_current_user] = lambda: self.user
        for target in ("app.services.intel.kev_catalog",):
            patcher = mock.patch(target, return_value={"by_cve": {}})
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch("app.services.intel.epss_scores", return_value={})
        patcher.start()
        self.addCleanup(patcher.stop)
        db = self.Session()
        scan = Scan(scan_name="net", scan_type="network", tool="nmap", target="10.0.0.5", status="completed")
        db.add(scan)
        db.flush()
        self.finding = Finding(scan_id=scan.id, title="Redis responds without authentication challenge", category="network",
                               source="network-db", status="open", port=6379, protocol="tcp", state="open", severity="critical",
                               evidence="INFO returned server details without AUTH", remediation="Require authentication.")
        self.other = Finding(scan_id=scan.id, title="Telnet enabled", category="network", source="nmap", status="open",
                             port=23, protocol="tcp", state="open", severity="high")
        db.add_all([self.finding, self.other])
        db.commit()
        db.close()

    def _model(self, available=True):
        """Pretend the local model is (or isn't) set up."""
        for target in ("app.services.ai.is_nim_configured", "app.routers.ai.is_nim_configured"):
            patcher = mock.patch(target, return_value=available)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch("app.services.ai._provider", return_value="ollama" if available else "")
        patcher.start()
        self.addCleanup(patcher.stop)

    def _finish(self, job):
        self.assertTrue(_wait(lambda: self.client.get(f"/ai/jobs/{job['job_id']}").json()["status"] in {"done", "error"}))
        return self.client.get(f"/ai/jobs/{job['job_id']}").json()

    def test_remediation_runs_in_the_background_and_is_stored(self):
        self._model()
        gate = threading.Event()
        fake = FakeModel(REMEDIATION, gate=gate)
        with mock.patch("app.services.ai._ollama_chat", fake):
            started = self.client.post(f"/ai/finding/{self.finding.id}/remediation/start")
            self.assertEqual(started.status_code, 200, started.text)
            job = started.json()
            self.assertIn(job["status"], {"queued", "running"})  # the request did not wait for the model
            self.assertTrue(_wait(lambda: self.client.get(f"/ai/jobs/{job['job_id']}").json()["phase"] == "reading"))
            # The page reloads: the context says the analysis is still running.
            ctx = self.client.get(f"/ai/finding-context/{self.finding.id}").json()
            self.assertEqual(ctx["jobs"]["remediation"]["job_id"], job["job_id"])
            self.assertEqual(ctx["analyses"], {})
            gate.set()
            done = self._finish(job)
            self.assertEqual(done["status"], "done", done)
            self.assertEqual(done["result"]["provider"], "ollama")
            self.assertEqual(done["result"]["data"], REMEDIATION)
            self.assertEqual(done["tokens"], 7)

            # Asked again: the stored answer comes back at once, without the model.
            again = self.client.post(f"/ai/finding/{self.finding.id}/remediation/start").json()
            self.assertEqual(again["status"], "done")
            self.assertTrue(again["result"]["cached"])
            self.assertEqual(fake.calls, 1)

        # Opening the finding shows the stored answer straight away, without counting a hit.
        ctx = self.client.get(f"/ai/finding-context/{self.finding.id}").json()
        self.assertEqual(ctx["analyses"]["remediation"]["data"], REMEDIATION)
        self.assertEqual(ctx["jobs"], {})
        db = self.Session()
        self.assertEqual(db.query(AIAnalysisCache).one().hit_count, 1)  # the second start, not the page view
        self.assertEqual(sorted(r.decision_reason for r in db.query(AIDecisionLog).all()), ["Cache hit", "Fresh analysis"])
        db.close()

    def test_someone_else_cannot_read_my_job(self):
        self._model()
        gate = threading.Event()
        with mock.patch("app.services.ai._ollama_chat", FakeModel(REMEDIATION, gate=gate)):
            job = self.client.post(f"/ai/finding/{self.finding.id}/remediation/start").json()
            self.user = SimpleNamespace(username="mallory", role="analyst", is_active=True, tenant_id="default")
            self.assertEqual(self.client.get(f"/ai/jobs/{job['job_id']}").status_code, 404)
            gate.set()
            self.user = SimpleNamespace(username="ana", role="analyst", is_active=True, tenant_id="default")
            self._finish(job)

    def test_without_a_model_the_rule_based_answer_is_immediate(self):
        self._model(available=False)
        r = self.client.post(f"/ai/finding/{self.finding.id}/remediation/start")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["status"], "done")
        self.assertEqual(r.json()["result"]["provider"], "local-fallback")
        # Guesswork analyses are still refused without a model.
        self.assertEqual(self.client.post(f"/ai/finding/{self.finding.id}/risk-score/start").status_code, 409)
        self.assertEqual(self.client.post(f"/ai/finding/{self.finding.id}/nonsense/start").status_code, 404)
        self.assertEqual(self.client.post("/ai/finding/not-a-uuid/remediation/start").status_code, 404)

    def test_model_only_analysis_fails_as_an_error_job(self):
        self._model()
        bad = FakeModel({"risk_score": 140, "priority": "Urgent", "reason": "x"})  # violates the schema
        with mock.patch("app.services.ai._ollama_chat", bad):
            job = self.client.post(f"/ai/finding/{self.finding.id}/risk-score/start").json()
            done = self._finish(job)
        self.assertEqual(done["status"], "error")
        self.assertEqual(done["error_status"], 503)
        self.assertIn("couldn't answer", done["error"])
        self.assertEqual(bad.calls, 1)  # no second, slow attempt

    def test_plan_runs_in_the_background_with_a_compact_prompt(self):
        self._model()
        fake = FakeModel("1. Require Redis AUTH on 10.0.0.5.\n2. Disable Telnet on 10.0.0.5.")
        with mock.patch("app.services.ai._ollama_chat", fake):
            r = self.client.post("/ai/assist/start", json={"mode": "remediation-plan", "prompt": "Plan it.",
                                                           "finding_ids": [str(self.finding.id), str(self.other.id), "junk"]})
            self.assertEqual(r.status_code, 200, r.text)
            done = self._finish(r.json())
        self.assertEqual(done["status"], "done", done)
        self.assertEqual(done["result"]["provider"], "ollama")
        self.assertIn("Disable Telnet", done["result"]["content"])
        self.assertTrue(fake.text)
        self.assertGreater(fake.time_budget, ai_service._ollama_timeout())  # a background plan may take longer
        sent = fake.messages[-1]["content"]
        self.assertIn("Redis responds without authentication challenge", sent)
        self.assertNotIn("metadata", sent)

    def test_warmup_reports_when_no_model_is_set_up(self):
        self._model(available=False)
        self.assertEqual(self.client.post("/ai/warmup").json(), {"state": "unavailable"})


class FakeStream:
    def __init__(self, lines, status=200):
        self.lines, self.status_code = lines, status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        pass

    def iter_lines(self):
        for line in self.lines:
            yield json.dumps(line).encode()


class OllamaCallTests(unittest.TestCase):
    def setUp(self):
        for target, value in (("app.services.ai._provider", "ollama"), ("app.services.ai.ollama_model_loaded", False)):
            patcher = mock.patch(target, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _stream(self, lines):
        return mock.patch("app.services.ai.requests.post", return_value=FakeStream(lines))

    def test_streamed_answer_reports_progress_and_is_schema_bound(self):
        tokens = ['{"remediation_steps":["Set ', 'requirepass."],', '"patches":[],', '"configuration_fix":"requirepass x"}']
        lines = [{"message": {"content": t}, "done": False} for t in tokens] + [{"message": {"content": ""}, "done": True, "done_reason": "stop"}]
        phases = []
        with self._stream(lines) as post:
            provider, model, data = ai_service._nim_json_analysis(
                "remediation", {"vulnerability": "Redis without AUTH", "cve": None, "references": []}, AIRemediationResponse,
                lambda phase, n: phases.append((phase, n)))
        self.assertEqual(provider, "ollama")
        self.assertEqual(data["remediation_steps"], ["Set requirepass."])
        # The model was not in memory yet: it is loaded first, then reads the finding, then writes.
        self.assertEqual(phases[:2], [("loading", 0), ("reading", 0)])
        self.assertEqual(phases[-1], ("writing", 4))
        urls = [c.args[0] for c in post.call_args_list]
        self.assertTrue(urls[0].endswith("/api/generate"))
        self.assertEqual([u for u in urls if u.endswith("/api/chat")], urls[1:2])
        body = post.call_args.kwargs["json"]
        self.assertTrue(body["stream"])
        self.assertEqual(body["format"]["required"], ["remediation_steps", "patches", "configuration_fix"])
        self.assertEqual(body["format"]["properties"]["remediation_steps"]["maxItems"], 5)
        self.assertNotIn("cve", body["messages"][-1]["content"])  # empty fields are not sent to the model

    def test_cut_off_answer_is_an_error_not_a_retry(self):
        lines = [{"message": {"content": '{"risk_score":'}, "done": False}, {"done": True, "done_reason": "length"}]
        with self._stream(lines) as post, self.assertRaises(RuntimeError):
            ai_service._nim_json_analysis("risk-score", {"vulnerability": "x"}, AIRiskScoreResponse)
        self.assertEqual(sum(1 for c in post.call_args_list if c.args[0].endswith("/api/chat")), 1)

    def test_cut_off_plan_text_is_kept_and_marked(self):
        lines = [{"message": {"content": "1. Require Redis AUTH on 10.0.0.5"}, "done": False}, {"done": True, "done_reason": "length"}]
        with self._stream(lines) as post:
            _, response = ai_service._ollama_chat([{"role": "user", "content": "plan"}], text=True)
        content = response["choices"][0]["message"]["content"]
        self.assertTrue(content.startswith("1. Require Redis AUTH"))
        self.assertIn("length limit", content)
        self.assertNotIn("format", post.call_args.kwargs["json"])  # plain text, not JSON

    def test_warm_up_loads_then_primes_the_remediation_prompt(self):
        with mock.patch("app.services.ai.is_nim_configured", return_value=True), \
                mock.patch("app.services.ai.ollama_model_loaded", side_effect=[False, True]), \
                mock.patch("app.services.ai.requests.post") as post:
            self.assertEqual(ai_service.warm_model(), "loading")
            ai_service._warmup["thread"].join(5)
        load, prime = post.call_args_list
        self.assertTrue(load.args[0].endswith("/api/generate"))
        self.assertGreaterEqual(load.kwargs["timeout"][1], 600)  # a slow load is waited for, not cancelled
        self.assertTrue(prime.args[0].endswith("/api/chat"))
        self.assertEqual(prime.kwargs["json"]["options"]["num_predict"], 1)
        primed = prime.kwargs["json"]["messages"]
        real = ai_service._ollama_messages("remediation", '{"vulnerability":"Redis without AUTH"}')
        self.assertEqual(primed[0], real[0])
        self.assertTrue(real[1]["content"].startswith(primed[1]["content"]))  # the part Ollama can reuse

    def test_error_from_ollama_is_reported(self):
        with self._stream([{"error": "model requires more system memory"}]), self.assertRaises(RuntimeError) as ctx:
            ai_service._ollama_chat([{"role": "user", "content": "x"}])
        self.assertIn("more system memory", str(ctx.exception))


class PromptSizeTests(unittest.TestCase):
    def test_long_scanner_text_is_cut_for_the_local_model_but_not_the_cache_key(self):
        payload = {"vulnerability": "SQL Injection", "scan_details": "x" * 5000, "cve": None, "references": [], "cvss": 9.8}
        text = ai_service._ollama_finding_text(payload)
        self.assertLess(len(text), 1400)
        self.assertNotIn('"cve"', text)
        self.assertNotIn("references", text)
        other = dict(payload, scan_details="x" * 4999)
        self.assertNotEqual(ai_service._cache_key("remediation", payload), ai_service._cache_key("remediation", other))

    def test_plan_context_leaves_out_raw_scanner_metadata(self):
        finding = Finding(title="SQL Injection", severity="critical", source="zap", evidence="e" * 900, remediation="r" * 2000,
                          finding_metadata={"url": "http://app/login", "cwe_id": "89", "raw_response": "z" * 20000})
        context = ai_service._plan_finding_context(finding, None)
        self.assertEqual(context["target"], "http://app/login")
        self.assertEqual(context["cwe"], "89")
        self.assertNotIn("raw_response", json.dumps(context))
        self.assertLess(len(json.dumps(context)), 1000)

    def test_same_issue_on_several_targets_is_one_plan_entry(self):
        import uuid

        a, b = uuid.uuid4(), uuid.uuid4()
        scans = {str(a): SimpleNamespace(target="10.0.0.5"), str(b): SimpleNamespace(target="10.0.0.6")}
        redis = dict(title="Redis responds without authentication challenge", severity="critical", source="network-db", port=6379)
        findings = [Finding(scan_id=a, **redis), Finding(scan_id=b, **redis), Finding(scan_id=a, **dict(redis, port=6380)),
                    Finding(scan_id=a, title="Telnet enabled", severity="high", source="nmap", port=23)]
        entries = ai_service._plan_findings(findings, scans)
        self.assertEqual([e["title"] for e in entries], ["Redis responds without authentication challenge", "Telnet enabled"])
        self.assertEqual(entries[0]["targets"], ["10.0.0.5:6379", "10.0.0.6:6379", "10.0.0.5:6380"])
        self.assertEqual(entries[1]["targets"], ["10.0.0.5:23"])


if __name__ == "__main__":
    unittest.main()
