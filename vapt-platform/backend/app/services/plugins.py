"""Plugins: Python plugins from the plugins directory and declarative HTTP checks.

Python plugins (app/plugin_sdk.py) are code: they are only loaded from PLUGINS_DIR, which the
operator controls, never uploaded through the API. A newly found plugin, or one whose code changed,
is registered disabled until an administrator enables it.

Declarative HTTP checks are data: an administrator can add them through the API. A check sends at
most five requests to paths of the scanned site itself and reports a finding when its matchers hit:

    {"name": "Exposed .git directory", "severity": "high",
     "requests": [{"method": "GET", "path": "/.git/config"}],
     "matchers": [{"type": "status", "status": [200]},
                  {"type": "word", "part": "body", "words": ["[core]"]}],
     "matchers_condition": "and",
     "remediation": "Block access to /.git on the web server."}

All plugin work happens inside a scan, against that scan's (authorized) target, with a time limit.
"""
from __future__ import annotations

import hashlib
import importlib.util
import inspect
import logging
import os
import re
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import requests
from sqlalchemy.orm import Session

from app.models.platform import PluginRegistration
from app.plugin_sdk import SEVERITIES, ScanContext, VaptPlugin, finding

logger = logging.getLogger(__name__)

PLUGINS_DIR = Path(os.getenv("PLUGINS_DIR", "/app/plugins"))
TIMEOUT = int(os.getenv("PLUGIN_TIMEOUT_SECONDS", "60"))
MAX_HOSTS = 256
USER_AGENT = "Mozilla/5.0 (compatible; VAPT-Platform plugin)"

_loaded: dict[str, VaptPlugin] = {}
_loaded_sha: dict[str, str] = {}
_lock = threading.Lock()


class PluginError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------------------------
# Python plugins
# ---------------------------------------------------------------------------------------------
def _plugin_file(entry: Path) -> Path | None:
    if entry.name.startswith(("_", ".")):
        return None
    if entry.is_dir() and (entry / "plugin.py").is_file():
        return entry / "plugin.py"
    if entry.is_file() and entry.suffix == ".py" and not entry.name.startswith("_"):
        return entry
    return None


def _load(path: Path, key: str) -> type[VaptPlugin]:
    mod_name = f"vapt_plugins.{key}"
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise PluginError("cannot load")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    classes = [c for _, c in inspect.getmembers(module, inspect.isclass)
               if issubclass(c, VaptPlugin) and c is not VaptPlugin and c.__module__ == mod_name]
    if len(classes) != 1:
        raise PluginError(f"expected one VaptPlugin subclass, found {len(classes)}")
    return classes[0]


def discover(db: Session, directory: Path | None = None, register: bool = True) -> dict[str, str]:
    """Load the plugins in the directory and sync their registrations. Returns {name: status}.

    Scanner nodes load with register=False: they run a plugin only if the code they loaded is the
    code an administrator approved (approved_sha256), and leave the registrations to the API."""
    directory = directory or PLUGINS_DIR
    result: dict[str, str] = {}
    with _lock:  # a plugin removed from the directory stops running at the next rescan
        _loaded.clear()
        _loaded_sha.clear()
    if not directory.is_dir():
        return result
    for entry in sorted(directory.iterdir()):
        path = _plugin_file(entry)
        if path is None:
            continue
        key = re.sub(r"[^A-Za-z0-9_]", "_", entry.stem)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        reg_name = None
        try:
            cls = _load(path, key)
            name = (cls.name or entry.stem).strip()[:80]
            reg_name = name
            with _lock:
                _loaded[name] = cls()
                _loaded_sha[name] = digest
            status = "loaded"
        except Exception as exc:  # a broken plugin must not stop the platform
            name = entry.stem
            status = f"error: {exc.__class__.__name__}: {exc}"[:500]
            logger.warning("Plugin %s failed to load: %s", entry.name, exc)
            cls = None
        if not register:
            result[reg_name or name] = status
            continue
        reg = db.query(PluginRegistration).filter(PluginRegistration.name == (reg_name or name),
                                                  PluginRegistration.plugin_type == "python").first()
        config = {"path": entry.name, "sha256": digest, "load_status": status,
                  "description": getattr(cls, "description", "") if cls else ""}
        if reg is None:
            reg = PluginRegistration(name=reg_name or name, plugin_type="python", enabled=False,
                                     entrypoint=f"{entry.name}:{cls.__name__ if cls else '?'}")
            db.add(reg)
            config["note"] = "New plugin: review the code, then enable it."
        elif (reg.config or {}).get("sha256") != digest:
            reg.enabled = False
            config["note"] = "The plugin's code changed: review it, then enable it again."
        else:
            config = {**(reg.config or {}), **config}
        reg.version = getattr(cls, "version", "?") if cls else reg.version or "?"
        reg.capabilities = cls.hooks() if cls else []
        reg.config = config
        if not cls:
            reg.enabled = False
        result[reg.name] = status
    if register:
        db.commit()
    return result


def load_all(register: bool = True) -> dict[str, str]:
    """Start-up: load the plugins directory. Never raises."""
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        found = discover(db, register=register)
        if found:
            logger.info("Plugins: %s", found)
        return found
    except Exception as exc:
        logger.warning("Plugin discovery failed: %s", exc)
        db.rollback()
        return {}
    finally:
        db.close()


def _approved(reg: PluginRegistration) -> bool:
    return reg.name in _loaded and (reg.config or {}).get("approved_sha256") == _loaded_sha.get(reg.name)


# ---------------------------------------------------------------------------------------------
# Declarative HTTP checks
# ---------------------------------------------------------------------------------------------
_METHODS = {"GET", "HEAD", "POST", "OPTIONS"}
_BLOCKED_HEADERS = {"host", "authorization", "cookie", "content-length", "transfer-encoding", "connection"}


def validate_http_check(t: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(t, dict):
        raise PluginError("The check must be a JSON object.")
    name = str(t.get("name") or "").strip()
    if not name or len(name) > 200:
        raise PluginError("Give the check a name (200 characters at most).")
    sev = str(t.get("severity") or "medium").lower()
    if sev not in SEVERITIES:
        raise PluginError(f"severity must be one of {', '.join(SEVERITIES)}.")
    reqs = t.get("requests") or []
    if not isinstance(reqs, list) or not 1 <= len(reqs) <= 5:
        raise PluginError("A check has one to five requests.")
    clean_reqs = []
    for r in reqs:
        method = str((r or {}).get("method") or "GET").upper()
        path = str((r or {}).get("path") or "")
        if method not in _METHODS:
            raise PluginError(f"method must be one of {', '.join(sorted(_METHODS))}.")
        if not path.startswith("/") or path.startswith("//") or "://" in path or "\\" in path or len(path) > 500:
            raise PluginError("Each path must start with / and stay on the scanned site.")
        headers = (r or {}).get("headers") or {}
        if not isinstance(headers, dict) or len(headers) > 10:
            raise PluginError("headers must be an object with at most 10 entries.")
        for k, v in headers.items():
            if str(k).lower() in _BLOCKED_HEADERS or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", str(k)) \
                    or len(str(v)) > 500 or "\n" in str(v) or "\r" in str(v):
                raise PluginError(f"Header '{k}' is not allowed.")
        body = str((r or {}).get("body") or "")
        if len(body) > 4096:
            raise PluginError("A request body is limited to 4 KB.")
        clean_reqs.append({"method": method, "path": path, "headers": {str(k): str(v) for k, v in headers.items()},
                           "body": body})
    matchers = t.get("matchers") or []
    if not isinstance(matchers, list) or not 1 <= len(matchers) <= 10:
        raise PluginError("A check has one to ten matchers.")
    clean_m = []
    for m in matchers:
        kind = str((m or {}).get("type") or "")
        part = str((m or {}).get("part") or "body")
        if part not in {"body", "header", "all"}:
            raise PluginError("part must be body, header or all.")
        cond = str((m or {}).get("condition") or "or").lower()
        if cond not in {"and", "or"}:
            raise PluginError("condition must be and or or.")
        item: dict[str, Any] = {"type": kind, "part": part, "condition": cond, "negative": bool((m or {}).get("negative"))}
        if kind == "status":
            codes = [int(c) for c in (m.get("status") or [])]
            if not codes or any(not 100 <= c <= 599 for c in codes):
                raise PluginError("status matchers need HTTP status codes.")
            item["status"] = codes
        elif kind == "word":
            words = [str(w) for w in (m.get("words") or [])]
            if not words or len(words) > 50 or any(not w or len(w) > 200 for w in words):
                raise PluginError("word matchers need 1-50 words of up to 200 characters.")
            item["words"] = words
            item["case_insensitive"] = bool(m.get("case_insensitive"))
        elif kind == "regex":
            patterns = [str(p) for p in (m.get("regex") or [])]
            if not patterns or len(patterns) > 10:
                raise PluginError("regex matchers need 1-10 patterns.")
            for p in patterns:
                if len(p) > 500:
                    raise PluginError("A pattern is limited to 500 characters.")
                try:
                    re.compile(p)
                except re.error as exc:
                    raise PluginError(f"Invalid regular expression: {exc}") from exc
            item["regex"] = patterns
        else:
            raise PluginError("Matcher type must be status, word or regex.")
        clean_m.append(item)
    cond = str(t.get("matchers_condition") or "and").lower()
    if cond not in {"and", "or"}:
        raise PluginError("matchers_condition must be and or or.")
    refs = [str(x)[:500] for x in (t.get("references") or [])][:10]
    return {"name": name, "severity": sev, "requests": clean_reqs, "matchers": clean_m, "matchers_condition": cond,
            "description": str(t.get("description") or "")[:2000], "remediation": str(t.get("remediation") or "")[:2000],
            "references": refs, "cve": (str(t.get("cve")).strip()[:30] if t.get("cve") else None)}


def _match_one(m: dict[str, Any], status: int, headers: str, body: str) -> tuple[bool, str]:
    text = {"body": body, "header": headers, "all": headers + "\n" + body}[m["part"]]
    hits: list[str] = []
    if m["type"] == "status":
        ok = status in m["status"]
        hits = [str(status)] if ok else []
    elif m["type"] == "word":
        hay = text.lower() if m.get("case_insensitive") else text
        found = [w for w in m["words"] if (w.lower() if m.get("case_insensitive") else w) in hay]
        ok = (len(found) == len(m["words"])) if m["condition"] == "and" else bool(found)
        hits = found
    else:
        found = [mt.group(0)[:120] for p in m["regex"] for mt in [re.search(p, text)] if mt]
        ok = (len(found) == len(m["regex"])) if m["condition"] == "and" else bool(found)
        hits = found
    if m.get("negative"):
        return (not ok), ""
    return ok, ", ".join(hits[:5])


def run_http_check(t: dict[str, Any], base_url: str, http: Callable[..., Any]) -> list[dict[str, Any]]:
    base = base_url.rstrip("/")
    for r in t["requests"]:
        url = base + r["path"]
        try:
            resp = http(r["method"], url, headers=r["headers"], data=r["body"] or None)
        except Exception:
            continue
        body = (resp.text or "")[:1_000_000] if r["method"] != "HEAD" else ""
        headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        results = [_match_one(m, resp.status_code, headers, body) for m in t["matchers"]]
        ok = all(x[0] for x in results) if t["matchers_condition"] == "and" else any(x[0] for x in results)
        if ok:
            matched = "; ".join(x[1] for x in results if x[1])
            evidence = f"{r['method']} {r['path']} -> HTTP {resp.status_code}" + (f"; matched: {matched}" if matched else "")
            desc = t.get("description") or ""
            return [finding(t["name"], t["severity"], url=url, evidence=(desc + "\n\n" if desc else "") + evidence,
                            remediation=t.get("remediation") or "", references=t.get("references"), cve=t.get("cve"))]
    return []


def scoped_http(target: str, auth_headers: list[str] | None = None) -> Callable[..., Any]:
    """HTTP for plugins: only the scanned origin, the scan's sign-in headers, no redirects."""
    from app.services.web_auth import origin_of, same_origin

    origin = origin_of(target)
    extra = {}
    for h in auth_headers or []:
        k, _, v = h.partition(":")
        if k.strip():
            extra[k.strip()] = v.strip()

    def call(method: str, url: str, **kwargs):
        if not same_origin(url, origin):
            raise PluginError(f"Plugins may only contact the scanned site ({origin}).")
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        headers = {"User-Agent": USER_AGENT, **(kwargs.pop("headers", None) or {}), **extra}
        kwargs.setdefault("timeout", 15)
        return requests.request(method, url, headers=headers, verify=False, allow_redirects=False, **kwargs)

    return call


# ---------------------------------------------------------------------------------------------
# Running plugins during a scan
# ---------------------------------------------------------------------------------------------
def _call(fn: Callable[..., Any], *args, timeout: int = TIMEOUT) -> Any:
    box: dict[str, Any] = {}

    def run():
        try:
            box["value"] = fn(*args)
        except Exception as exc:  # recorded on the plugin
            box["error"] = exc

    t = threading.Thread(target=run, daemon=True, name="plugin-hook")
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise PluginError(f"timed out after {timeout}s")
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _valid(items: Any, source: str) -> list[dict[str, Any]]:
    out = []
    for f in items or []:
        if not isinstance(f, dict) or not f.get("title"):
            continue
        sev = str(f.get("severity") or "medium").lower()
        if sev not in SEVERITIES:
            continue
        try:
            port = int(f.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        meta = dict(f.get("metadata") or {})
        meta["plugin"] = source
        out.append({**f, "severity": sev, "port": port, "protocol": f.get("protocol") or "tcp",
                    "state": f.get("state") or "open", "category": f.get("category") or "plugin",
                    "source": f"plugin:{source}"[:60], "metadata": meta})
    return out


def _note(reg: PluginRegistration, error: str | None) -> None:
    cfg = dict(reg.config or {})
    cfg["last_run_at"] = _now()
    cfg["last_error"] = error
    reg.config = cfg


def _hosts(findings: list[dict[str, Any]], target: str) -> dict[str, list[int]]:
    hosts: dict[str, set[int]] = {}
    for f in findings:
        meta = f.get("metadata") or {}
        host = meta.get("host") or meta.get("ip_address") or meta.get("hostname")
        if not host or (f.get("state") or "open") != "open":
            continue
        hosts.setdefault(str(host), set())
        if f.get("port"):
            hosts[str(host)].add(int(f["port"]))
    if not hosts and target and "/" not in target:
        hosts[target] = set()
    return {h: sorted(p) for h, p in list(hosts.items())[:MAX_HOSTS]}


def run_scan_hooks(db: Session, scan, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run enabled plugins for a scan's results. Active checks run once per scan."""
    regs = db.query(PluginRegistration).filter(PluginRegistration.enabled.is_(True)).all()
    if not regs:
        return findings
    meta = scan.engine_metadata or {}
    active = scan.status != "completed" and not meta.get("plugin_checks_done")
    is_web = scan.tool == "zap" or (scan.scan_type or "") == "web"
    is_network = not is_web and (scan.tool == "openvas" or (scan.scan_type or "") == "network")
    auth_headers: list[str] = []
    if is_web:
        from app.services import web_pipeline as wp

        auth_headers = wp.thread_auth()[0]
    http = None
    if is_web:
        try:
            http = scoped_http(scan.target, auth_headers)
        except Exception:
            http = None
    ctx = ScanContext(scan_id=str(scan.id), scan_type=scan.scan_type or "", target=scan.target or "",
                      tenant_id=scan.tenant_id or "default", auth_headers=auth_headers, _http=http)
    extra: list[dict[str, Any]] = []
    if active:
        for reg in regs:
            error = None
            try:
                if reg.plugin_type == "http_check" and is_web and http is not None:
                    extra += _valid(_call(run_http_check, reg.config["template"], scan.target, http), reg.name)
                elif reg.plugin_type == "python" and _approved(reg):
                    plugin = _loaded[reg.name]
                    hooks = type(plugin).hooks()
                    if is_web and "check_web" in hooks:
                        extra += _valid(_call(plugin.check_web, scan.target, ctx), reg.name)
                    if is_network and "check_host" in hooks:
                        for host, ports in _hosts(findings, scan.target).items():
                            extra += _valid(_call(plugin.check_host, host, ports, ctx), reg.name)
                else:
                    continue
            except Exception as exc:
                error = f"{exc.__class__.__name__}: {exc}"[:500]
                logger.warning("Plugin %s failed on scan %s: %s", reg.name, scan.id, error)
            _note(reg, error)
        scan.engine_metadata = {**meta, "plugin_checks_done": True,
                                "plugin_findings": len(extra)}
    result = list(findings) + extra
    for reg in regs:
        if reg.plugin_type != "python" or not _approved(reg):
            continue
        plugin = _loaded[reg.name]
        if "on_findings" not in type(plugin).hooks():
            continue
        try:
            out = _call(plugin.on_findings, list(result), ctx, timeout=min(TIMEOUT, 30))
            if isinstance(out, list) and all(isinstance(x, dict) for x in out):
                result = out
            else:
                raise PluginError("on_findings must return a list of findings")
        except Exception as exc:
            _note(reg, f"on_findings: {exc}"[:500])
    return result


def loaded_names() -> list[str]:
    return sorted(_loaded)
