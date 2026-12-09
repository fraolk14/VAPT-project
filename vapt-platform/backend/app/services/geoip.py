"""Offline IP geolocation from a local MaxMind-format (.mmdb) database.

The live threat map used to send every attacker IP to ip-api.com. When that service is slow,
rate-limits the server or cannot be reached from its network, the map had no locations at all and
every rebuild waited for a 20-second timeout. A local database answers in microseconds and works
offline.

By default the free DB-IP Lite "city" and "ASN" databases are downloaded in the background into the
API's data volume and refreshed about once a month (about 65 MB to download, 140 MB on disk).
DB-IP Lite is licensed CC BY 4.0 and must be credited: "IP Geolocation by DB-IP" (https://db-ip.com).
The threat map's feed list shows that credit.

Settings:
  GEOIP_DOWNLOAD      off = never download (use only the files below, or the online fallback)
  GEOIP_DIR           where downloaded databases are kept (default: app/data/geoip, on the data volume)
  GEOIP_CITY_DB       a city database to use instead, e.g. MaxMind GeoLite2-City.mmdb
  GEOIP_ASN_DB        an ASN database to use instead, e.g. MaxMind GeoLite2-ASN.mmdb
  GEOIP_DOWNLOAD_URL  base URL of the DB-IP Lite files (default https://download.db-ip.com/free)
  GEOIP_MAX_AGE_DAYS  download again when a file is older than this (default 35)
"""
from __future__ import annotations

import ipaddress
import logging
import os
import shutil
import threading
import time
import zlib
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import requests

log = logging.getLogger(__name__)

DEFAULT_URL = "https://download.db-ip.com/free"
FILES = {"city": "dbip-city-lite", "asn": "dbip-asn-lite"}
ATTRIBUTION = "IP Geolocation by DB-IP (db-ip.com), CC BY 4.0"
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024  # compressed; the city file is about 60 MB
MAX_FILE_BYTES = 600 * 1024 * 1024  # decompressed; the city file is about 130 MB
MIN_FREE_BYTES = 1024 * 1024 * 1024
RETRY_SECONDS = 6 * 3600  # after a failed download
CHECK_SECONDS = 60  # how often to look for a new file or a needed download
USER_AGENT = {"User-Agent": "VAPT-Platform-GeoIP/1.0"}

_lock = threading.Lock()
_readers: dict[str, Any] = {}  # kind -> open maxminddb reader
_loaded: dict[str, tuple[str, float]] = {}  # kind -> (path, mtime) of the open reader
_checked: dict[str, float] = {}  # kind -> when its file was last looked at
_state: dict[str, Any] = {"checked": 0.0, "downloading": False, "failed_at": 0.0, "error": ""}
_listeners: list[Callable[[], None]] = []


def _off(value: str) -> bool:
    return value.strip().lower() in {"off", "0", "false", "no"}


def download_enabled() -> bool:
    return not _off(os.getenv("GEOIP_DOWNLOAD", "on"))


def data_dir() -> Path:
    custom = os.getenv("GEOIP_DIR", "").strip()
    return Path(custom) if custom else Path(__file__).resolve().parents[1] / "data" / "geoip"


def _configured(kind: str) -> Path | None:
    value = os.getenv(f"GEOIP_{kind.upper()}_DB", "").strip()
    return Path(value) if value else None


def db_path(kind: str) -> Path:
    return _configured(kind) or data_dir() / f"{FILES[kind]}.mmdb"


def _max_age_seconds() -> float:
    try:
        days = float(os.getenv("GEOIP_MAX_AGE_DAYS", "35"))
    except ValueError:
        days = 35.0
    return max(days, 1.0) * 86400


def on_update(callback: Callable[[], None]) -> None:
    """Call back after a download installs a new database (the threat map rebuilds itself)."""
    _listeners.append(callback)


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def _open(path: Path):
    import maxminddb

    return maxminddb.open_database(str(path), maxminddb.MODE_AUTO)


def _reader(kind: str):
    """The open reader for kind, reopened when its file is replaced (checked at most once a minute).

    A replaced reader is not closed: a lookup in another thread may still be using it, and it is
    released once nothing refers to it.
    """
    now = time.time()
    with _lock:
        current = _readers.get(kind)
        if now - _checked.get(kind, 0.0) < CHECK_SECONDS:
            return current
        _checked[kind] = now
        path = db_path(kind)
        try:
            mtime = path.stat().st_mtime
        except OSError:
            return current
        if current is not None and _loaded.get(kind) == (str(path), mtime):
            return current
        try:
            reader = _open(path)
        except Exception as exc:  # a damaged file: keep what we have
            log.warning("GeoIP: cannot open %s: %s", path, exc)
            return current
        _readers[kind], _loaded[kind] = reader, (str(path), mtime)
        return reader


def available() -> bool:
    return _reader("city") is not None


def _en(obj: dict | None) -> str:
    return str(((obj or {}).get("names") or {}).get("en") or "")


def lookup(ip: str) -> dict | None:
    """The location of a public IP from the local database, in the threat map's shape, or None."""
    ensure_async()
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if not addr.is_global:
        return None
    city = _reader("city")
    if city is None:
        return None
    try:
        rec = city.get(str(addr)) or {}
    except Exception:
        return None
    loc = rec.get("location") or {}
    lat, lon = loc.get("latitude"), loc.get("longitude")
    if lat is None or lon is None:
        return None
    country = rec.get("country") or rec.get("registered_country") or {}
    geo = {"country": _en(country) or "Unknown", "cc": str(country.get("iso_code") or ""), "city": _en(rec.get("city")),
           "lat": float(lat), "lon": float(lon), "asn": ""}
    asn = _reader("asn")
    if asn is not None:
        try:
            row = asn.get(str(addr)) or {}
        except Exception:
            row = {}
        number, org = row.get("autonomous_system_number"), row.get("autonomous_system_organization")
        geo["asn"] = " ".join(part for part in (f"AS{number}" if number else "", str(org or "")) if part)
    return geo


def status() -> dict:
    """For the threat map's feed list: is a local database in use, and whose (with the DB-IP credit)."""
    city = _reader("city")
    if city is not None:
        try:
            meta = city.metadata()
            built = datetime.fromtimestamp(int(meta.build_epoch), timezone.utc).date().isoformat()
            kind = str(meta.database_type)
        except Exception:
            built, kind = "unknown", "local database"
        if _configured("city") is None or "dbip" in kind.lower().replace("-", ""):
            return {"status": "connected", "detail": f"{ATTRIBUTION} · offline database built {built}"}
        if "geolite" in kind.lower():
            kind = "GeoLite2 data created by MaxMind (maxmind.com)"
        return {"status": "connected", "detail": f"{kind} · offline database built {built}"}
    if _state["downloading"]:
        return {"status": "pending", "detail": "Downloading the offline IP database (DB-IP Lite, about 65 MB)…"}
    if not download_enabled():
        return {"status": "unavailable", "detail": "No offline IP database (GEOIP_DOWNLOAD=off and no GEOIP_CITY_DB)."}
    if _state["error"]:
        return {"status": "unavailable", "detail": f"Offline IP database download failed: {_state['error']}"}
    return {"status": "pending", "detail": "The offline IP database will be downloaded shortly."}


# ---------------------------------------------------------------------------
# Downloading
# ---------------------------------------------------------------------------

def _needs_download(path: Path, now: float) -> bool:
    try:
        return now - path.stat().st_mtime > _max_age_seconds()
    except OSError:
        return True


def ensure_async() -> None:
    """Start a background download when a database is missing or out of date. Never blocks."""
    if not download_enabled():
        return
    now = time.time()
    with _lock:
        if _state["downloading"] or now - _state["checked"] < CHECK_SECONDS:
            return
        _state["checked"] = now
        if now - _state["failed_at"] < RETRY_SECONDS:
            return
        kinds = [k for k in FILES if _configured(k) is None and _needs_download(db_path(k), now)]
        if not kinds:
            return
        _state["downloading"] = True
    threading.Thread(target=_download_all, args=(kinds,), name="geoip-download", daemon=True).start()


def _download_all(kinds: list[str]) -> None:
    installed = []
    try:
        for kind in kinds:
            download(kind)
            installed.append(kind)
        _state.update(error="", failed_at=0.0)
    except Exception as exc:
        _state.update(error=str(exc)[:200], failed_at=time.time())
        log.warning("GeoIP: download failed: %s", exc)
    finally:
        with _lock:
            _state["downloading"] = False
            for kind in installed:
                _checked.pop(kind, None)  # open the new file on the next lookup
    if installed:
        for callback in list(_listeners):
            try:
                callback()
            except Exception:
                log.exception("GeoIP: update callback failed")


def _months(today: date | None = None) -> list[str]:
    """This month's file, then last month's (a new month's file appears some hours into the 1st)."""
    first = (today or datetime.now(timezone.utc).date()).replace(day=1)
    previous = (first - timedelta(days=1)).replace(day=1)
    return [first.strftime("%Y-%m"), previous.strftime("%Y-%m")]


def download(kind: str, *, session=requests) -> Path:
    """Fetch the current DB-IP Lite file for kind, check that it reads, and swap it in atomically."""
    target = data_dir() / f"{FILES[kind]}.mmdb"
    target.parent.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(target.parent).free
    if free < MIN_FREE_BYTES:
        raise RuntimeError(f"only {free // 2**20} MB free in {target.parent}; 1 GB is needed to download the IP database")
    base = os.getenv("GEOIP_DOWNLOAD_URL", DEFAULT_URL).strip().rstrip("/")
    for stale in target.parent.glob(f"{target.name}.*.part"):  # left behind by a crash or restart
        try:
            if time.time() - stale.stat().st_mtime > 86400:
                stale.unlink()
        except OSError:
            pass
    part = target.with_name(f"{target.name}.{os.getpid()}.part")  # one per process if several API workers run
    missing = []
    for month in _months():
        url = f"{base}/{FILES[kind]}-{month}.mmdb.gz"
        try:
            _fetch_gz(url, part, session)
        except FileNotFoundError:
            missing.append(month)
            continue
        _validate(part, kind)
        os.replace(part, target)
        log.info("GeoIP: installed %s from %s", target.name, url)
        return target
    raise RuntimeError(f"no DB-IP Lite {kind} file published for {', '.join(missing)}")


INTERRUPTIONS = (requests.ConnectionError, requests.Timeout, requests.exceptions.ChunkedEncodingError)
MAX_STALLED_RETRIES = 5  # give up after this many interruptions in a row that brought no new data


def _fetch_gz(url: str, dest: Path, session) -> None:
    """Stream a .gz download into dest, decompressing on the fly, with size limits.

    Slow links often drop a long download part-way. The download then continues where it stopped
    (an HTTP Range request) instead of starting again; a server that ignores Range starts it over.
    """
    st = {"received": 0, "written": 0, "inflate": zlib.decompressobj(16 + zlib.MAX_WBITS)}

    def restart(out) -> None:
        out.seek(0)
        out.truncate()
        st.update(received=0, written=0, inflate=zlib.decompressobj(16 + zlib.MAX_WBITS))

    def feed(out, chunk: bytes) -> None:
        st["received"] += len(chunk)
        if st["received"] > MAX_DOWNLOAD_BYTES:
            raise ValueError("the download is larger than expected")
        pending = chunk
        while pending:
            data = st["inflate"].decompress(pending, 1 << 22)
            st["written"] += len(data)
            if st["written"] > MAX_FILE_BYTES:
                raise ValueError("the database is larger than expected")
            out.write(data)
            pending = st["inflate"].unconsumed_tail

    stalled = 0
    try:
        with open(dest, "wb") as out:
            while not st["inflate"].eof:
                before = st["received"]
                headers = dict(USER_AGENT)
                if before:
                    headers["Range"] = f"bytes={before}-"
                try:
                    with session.get(url, headers=headers, stream=True, timeout=(10, 60)) as response:
                        if response.status_code == 404:
                            raise FileNotFoundError(url)
                        response.raise_for_status()
                        if before and response.status_code != 206:
                            restart(out)  # the server ignored Range: take the whole file from this response
                        for chunk in response.iter_content(1 << 20):
                            feed(out, chunk)
                    if not st["inflate"].eof:
                        raise ValueError("the download was cut short")
                except INTERRUPTIONS as exc:
                    stalled = 0 if st["received"] > before else stalled + 1
                    if stalled >= MAX_STALLED_RETRIES:
                        raise
                    log.info("GeoIP: download interrupted after %d bytes (%s); resuming", st["received"], type(exc).__name__)
                    time.sleep(min(30, 2 * (stalled + 1)))
            out.write(st["inflate"].flush())
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


def _validate(path: Path, kind: str) -> None:
    """Refuse a file that does not open or does not answer a known address."""
    try:
        reader = _open(path)
        try:
            row = reader.get("8.8.8.8") or {}
        finally:
            reader.close()
    except Exception as exc:
        path.unlink(missing_ok=True)
        raise ValueError(f"the downloaded {kind} database does not open: {exc}") from exc
    ok = bool(row.get("autonomous_system_number")) if kind == "asn" else (row.get("location") or {}).get("latitude") is not None
    if not ok:
        path.unlink(missing_ok=True)
        raise ValueError(f"the downloaded {kind} database has no data for a known address")
