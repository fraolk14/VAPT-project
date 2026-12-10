"""AI analyses as background jobs, so a slow model never holds an HTTP request open.

The browser starts a job, gets its id straight away and polls it. The job reports what the model is doing
(waiting for its turn, loading into memory, reading the finding, writing the answer) and the answer lands in
ai_analysis_cache like a synchronous analysis, so the next request for the same finding is instant.

Jobs live in this process's memory (the API runs one uvicorn worker). After a restart a poll gets 404 and the
page says so; finished answers are in the cache either way.
"""
from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

# A local model answers one request at a time (OLLAMA_NUM_PARALLEL=1), so one worker keeps the queue honest:
# "1 analysis ahead of yours" is true, instead of several requests silently waiting inside Ollama.
_WORKERS = 1
_KEEP_FINISHED_SECONDS = 30 * 60
_MAX_JOBS = 500

_lock = threading.Lock()
_jobs: dict[str, dict[str, Any]] = {}
_active_by_key: dict[str, str] = {}  # cache key -> id of the job still queued or running for it
_executor: ThreadPoolExecutor | None = None
_seq = 0

PHASE_TEXT = {
    "queued": "Waiting for the AI model",
    "loading": "Loading the AI model into memory",
    "reading": "The AI model is reading the finding",
    "writing": "The AI model is writing the answer",
    "done": "",
}

Progress = Callable[[str, int], None]


def _pool() -> ThreadPoolExecutor:
    global _executor
    if _executor is None:
        _executor = ThreadPoolExecutor(max_workers=_WORKERS, thread_name_prefix="ai-job")
    return _executor


def _prune(now: float) -> None:
    finished = sorted((j["finished_at"], jid) for jid, j in _jobs.items() if j["status"] in {"done", "error"})
    for finished_at, jid in finished:
        if now - finished_at > _KEEP_FINISHED_SECONDS or len(_jobs) > _MAX_JOBS:
            _jobs.pop(jid, None)


def _snapshot(job: dict[str, Any]) -> dict[str, Any]:
    ahead = None
    if job["status"] == "queued":
        ahead = sum(1 for j in _jobs.values()
                    if j["status"] == "running" or (j["status"] == "queued" and j["seq"] < job["seq"]))
    end = job["finished_at"] or time.time()
    return {
        "job_id": job["id"],
        "finding_id": job["finding_id"],
        "analysis_type": job["analysis_type"],
        "status": job["status"],
        "phase": job["phase"],
        "message": job["error"] if job["status"] == "error" else PHASE_TEXT.get(job["phase"], ""),
        "ahead": ahead,
        "elapsed_seconds": round(end - job["created_at"], 1),
        "tokens": job["tokens"],
        "result": job["result"],
        "error": job["error"],
        "error_status": job["error_status"],
    }


def submit(*, cache_key: str, actor: str, finding_id: str, analysis_type: str,
           run: Callable[[Progress], dict[str, Any]]) -> dict[str, Any]:
    """Queue one analysis. An identical one already queued or running is joined, not repeated.

    `run(progress)` does the work and returns the result envelope. It may raise RuntimeError (its message is
    shown to the user) and calls progress(phase, tokens) as the model advances."""
    global _seq
    with _lock:
        _prune(time.time())
        existing = _jobs.get(_active_by_key.get(cache_key, ""))
        if existing and existing["status"] in {"queued", "running"}:
            existing["actors"].add(actor)
            return _snapshot(existing)
        _seq += 1
        job = {
            "id": uuid.uuid4().hex, "seq": _seq, "cache_key": cache_key, "finding_id": finding_id,
            "analysis_type": analysis_type, "actors": {actor}, "status": "queued", "phase": "queued", "tokens": 0,
            "created_at": time.time(), "finished_at": None, "result": None, "error": None, "error_status": None,
        }
        _jobs[job["id"]] = job
        _active_by_key[cache_key] = job["id"]
        snap = _snapshot(job)
    _pool().submit(_execute, job, run)
    return snap


def _execute(job: dict[str, Any], run: Callable[[Progress], dict[str, Any]]) -> None:
    with _lock:
        job.update(status="running", phase="reading")

    def progress(phase: str, tokens: int = 0) -> None:
        with _lock:
            if job["status"] == "running":
                job["phase"] = phase
                job["tokens"] = max(job["tokens"], int(tokens or 0))

    try:
        outcome = {"status": "done", "result": run(progress)}
    except RuntimeError as exc:
        text = str(exc)
        outcome = {"status": "error", "error": text, "error_status": 429 if "rate limit" in text.lower() else 503}
    except Exception as exc:  # noqa: BLE001 - a job must always finish, or the browser would poll forever
        outcome = {"status": "error", "error": f"The analysis failed ({exc.__class__.__name__}).", "error_status": 500}
    with _lock:
        job.update(phase="done", finished_at=time.time(), **outcome)
        if _active_by_key.get(job["cache_key"]) == job["id"]:
            _active_by_key.pop(job["cache_key"], None)


def get(job_id: str, actor: str) -> dict[str, Any] | None:
    """The job, if this user started or joined it."""
    with _lock:
        job = _jobs.get(job_id)
        if not job or actor not in job["actors"]:
            return None
        return _snapshot(job)


def active_for(finding_id: str, actor: str) -> dict[str, dict[str, Any]]:
    """This user's unfinished analyses of one finding, by type, so the page can pick them up after a reload."""
    with _lock:
        return {
            j["analysis_type"]: _snapshot(j)
            for j in _jobs.values()
            if j["finding_id"] == finding_id and actor in j["actors"] and j["status"] in {"queued", "running"}
        }


def reset_for_tests() -> None:
    with _lock:
        _jobs.clear()
        _active_by_key.clear()
