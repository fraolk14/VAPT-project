"""Bulk ingest of IDS / firewall alerts into `monitoring_events`.

`POST /api/operations/monitoring/alerts` takes what a log forwarder (Vector, Fluent Bit, Logstash)
sends from a real sensor:

  * Suricata EVE JSON `alert` records (also when they arrive wrapped in a syslog `message`);
  * pfSense `filterlog` lines (raw CSV, or a syslog record whose `message` holds one). Only inbound
    blocks are kept: a passed packet or an outbound block is not an attack on this network;
  * any JSON object that names a source IP, a destination and a signature / attack type.

The body is a JSON array, one JSON object, `{"alerts": [...]}`, or newline-delimited JSON
(optionally gzip-compressed). Each alert is stored with its original record as the payload, its own
timestamp, and status "ingested".

Unlike `POST /operations/monitoring/events`, an ingested alert opens no incident and queues no scan:
an IDS or firewall produces far too many for that. These rows feed the attack map's "Attacks aimed
at <country>" table (services/country_attacks.py).

Volume is bounded: a size and record cap per request, a per-caller record rate, identical
records (forwarder retries) dropped for an hour, inbound blocks of the same connection merged
within a request, and old rows pruned (retention days and a row cap).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import threading
import time
import zlib
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.operations import MonitoringEvent
from app.services import live_threat_map as ltm
from app.services.country_attacks import DST_HOST_PATHS, DST_PATHS, SRC_PATHS, TYPE_PATHS, _dig, _host, _ip


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


MAX_BODY_BYTES = _env_int("ALERT_INGEST_MAX_BYTES", 10 * 1024 * 1024)  # after gzip decompression too
MAX_RECORDS = _env_int("ALERT_INGEST_MAX_RECORDS", 5000)  # per request
RECORDS_PER_MINUTE = _env_int("ALERT_INGEST_RECORDS_PER_MINUTE", 30000)  # per caller (user or API key)
RETENTION_DAYS = _env_int("ALERT_RETENTION_DAYS", 365)
MAX_ROWS = _env_int("ALERT_MAX_ROWS", 1_000_000)
MAX_PAYLOAD_BYTES = 16 * 1024  # stored per alert; packet captures are dropped first
DEDUP_SECONDS = 3600
DEDUP_MAX = 200_000
PRUNE_EVERY_SECONDS = 3600
FUTURE_SKEW = timedelta(minutes=5)

STATUS = "ingested"
# Reserved for documentation and examples (RFC 5737, RFC 3849): never real traffic.
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
SEVERITIES = {"critical", "high", "medium", "low", "info"}
# Suricata: 1 is the most severe.
EVE_SEVERITY = {1: "high", 2: "medium", 3: "low"}
# Bulky EVE fields (raw packet and payload bytes) that the attack table never needs.
BULKY_KEYS = ("payload", "payload_printable", "packet", "packet_info", "stream", "files", "http_response_body",
              "http_request_body")

_lock = threading.Lock()
_seen: dict[str, float] = {}  # record fingerprint -> when first stored
_seen_order: deque = deque()
_rate: dict[str, deque] = {}  # caller -> (time, records) within the last minute
_last_prune = {"at": 0.0}


class IngestError(Exception):
    def __init__(self, status: int, detail: str, headers: dict | None = None):
        super().__init__(detail)
        self.status, self.detail, self.headers = status, detail, headers or {}


# ---------------------------------------------------------------------------------------------
# Body
# ---------------------------------------------------------------------------------------------
def decode_body(raw: bytes, content_encoding: str = "") -> bytes:
    """Undo gzip / deflate with the size cap applied to the decompressed bytes."""
    encoding = (content_encoding or "").strip().lower()
    if encoding in ("", "identity"):
        return raw
    if encoding not in ("gzip", "deflate", "x-gzip"):
        raise IngestError(415, f"Unsupported Content-Encoding {encoding!r}; send gzip, deflate or none.")
    wbits = zlib.MAX_WBITS | 16 if "gzip" in encoding else zlib.MAX_WBITS
    try:
        inflater = zlib.decompressobj(wbits)
        out = inflater.decompress(raw, MAX_BODY_BYTES + 1)
    except zlib.error as exc:
        raise IngestError(400, f"The body is not valid {encoding}.") from exc
    if len(out) > MAX_BODY_BYTES or inflater.unconsumed_tail:
        raise IngestError(413, f"The body is larger than {MAX_BODY_BYTES} bytes once decompressed. Send smaller batches.")
    return out


def parse_records(body: bytes) -> tuple[list, str | None]:
    """The records in a body, and a sensor name if the body carries one ({"sensor": ..., "alerts": [...]})."""
    try:
        text = body.decode("utf-8-sig").strip()
    except UnicodeDecodeError as exc:
        raise IngestError(400, "The body is not UTF-8 text.") from exc
    if not text:
        return [], None
    try:
        data = json.loads(text)
    except ValueError:
        data = None
        records = []
        for number, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except ValueError as exc:
                raise IngestError(400, f"Line {number} is not JSON. Send a JSON array, one JSON object, or one JSON object per line.") from exc
        return records, None
    if isinstance(data, list):
        return data, None
    if isinstance(data, dict):
        if isinstance(data.get("alerts"), list):
            sensor = data.get("sensor") or data.get("source")
            return data["alerts"], str(sensor) if isinstance(sensor, str) else None
        return [data], None
    raise IngestError(400, "Send a JSON array of alerts, one JSON object, or one JSON object per line.")


# ---------------------------------------------------------------------------------------------
# One record
# ---------------------------------------------------------------------------------------------
# BSD syslog "filterlog[123]: <csv>" or RFC 5424 "filterlog 123 - - <csv>".
_FILTERLOG_TAG = re.compile(r"filterlog(?:\[\d+\])?:\s*(.+)$|filterlog\s+\S+\s+\S+\s+(?:-|\[.*?\])\s+(.+)$")
_OFFSET_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")


def _when(rec: dict) -> datetime | None:
    for key in ("timestamp", "@timestamp", "time", "event_time"):
        value = rec.get(key)
        if isinstance(value, (int, float)) and value > 0:
            try:
                return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, timezone.utc)
            except (OverflowError, OSError, ValueError):
                continue
        if isinstance(value, str) and value.strip():
            text = _OFFSET_NO_COLON.sub(r"\1:\2", value.strip().replace("Z", "+00:00"))
            try:
                dt = datetime.fromisoformat(text)
            except ValueError:
                continue
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def _filterlog_line(rec: dict) -> str | None:
    """The CSV part of a pfSense filterlog entry, if this record is one."""
    message = rec.get("message") if isinstance(rec.get("message"), str) else rec.get("msg")
    if not isinstance(message, str):
        return None
    tagged = _FILTERLOG_TAG.search(message)
    if tagged:
        return (tagged.group(1) or tagged.group(2)).strip()
    program = str(rec.get("appname") or rec.get("program") or rec.get("ident") or "").lower()
    return message.strip() if program == "filterlog" else None


def _port(value: str) -> int | None:
    return int(value) if value.isdigit() and 0 < int(value) < 65536 else None


def parse_filterlog(line: str) -> dict | str:
    """A pfSense filterlog CSV line -> fields, or why it is not an inbound block we keep."""
    f = [x.strip() for x in line.split(",")]
    if len(f) < 17:
        return "unreadable pfSense filterlog line"
    action, direction, version = f[6].lower(), f[7].lower(), f[8]
    if version == "4" and len(f) >= 20:
        proto, src, dst, rest = f[16].lower(), f[18], f[19], f[20:]
    elif version == "6" and len(f) >= 17:
        proto, src, dst, rest = f[12].lower(), f[15], f[16], f[17:]
    else:
        return "unreadable pfSense filterlog line"
    if not (_ip(src) and _ip(dst)):
        return "unreadable pfSense filterlog line"
    if action != "block":
        return "firewall passed it (not blocked)"
    if direction != "in":
        return "outbound block (not an attack on this network)"
    sport = _port(rest[0]) if proto in ("tcp", "udp") and len(rest) >= 2 else None
    dport = _port(rest[1]) if proto in ("tcp", "udp") and len(rest) >= 2 else None
    if dport:
        service = ltm.PORT_NAMES.get(dport)
        label = f"inbound {proto.upper()} to port {dport}" + (f" ({service})" if service else "")
    else:
        label = f"inbound {proto.upper() or 'IP'}"
    return {"src_ip": _ip(src), "dest_ip": _ip(dst), "src_port": sport, "dest_port": dport, "proto": proto,
            "action": action, "direction": direction, "interface": f[4], "reason": f[5], "rule": f[0],
            "tracker": f[3], "attack_type": label}


ESSENTIAL_KEYS = ("timestamp", "@timestamp", "event_type", "src_ip", "dest_ip", "src_port", "dest_port", "proto",
                  "host", "alert", "attack_type", "signature")


def _size(value: Any) -> int:
    return len(json.dumps(value, default=str))


def _trim(rec: dict) -> dict:
    """The record as stored: packet bytes dropped, then the largest other fields, until it fits."""
    kept = {k: v for k, v in rec.items() if k not in BULKY_KEYS}
    if _size(kept) <= MAX_PAYLOAD_BYTES:
        return kept
    for key in sorted((k for k in kept if k not in ESSENTIAL_KEYS), key=lambda k: -_size(kept[k])):
        kept.pop(key)
        if _size(kept) <= MAX_PAYLOAD_BYTES:
            break
    kept["_truncated"] = True
    if _size(kept) > MAX_PAYLOAD_BYTES:  # an oversized essential field: keep only what the attack table reads
        alert = kept.get("alert") if isinstance(kept.get("alert"), dict) else {}
        kept = {k: (str(kept[k])[:500] if isinstance(kept[k], str) else kept[k]) for k in ESSENTIAL_KEYS
                if k in kept and not isinstance(kept[k], (dict, list))}
        kept["alert"] = {k: str(alert.get(k))[:500] for k in ("signature", "category", "severity", "signature_id") if k in alert}
        kept["_truncated"] = True
    return kept


def _documentation(value: Any) -> bool:
    ip = _ip(value)
    return bool(ip) and any(ipaddress.ip_address(ip) in net for net in DOC_NETS)


def normalize(rec: Any, sensor: str | None = None) -> dict | str:
    """A stored alert (source, event_type, target, severity, payload, at), or the reason it is skipped."""
    alert = _normalize(rec, sensor)
    if isinstance(alert, dict):
        payload = alert["payload"]
        if _documentation(_dig(payload, SRC_PATHS)) or _documentation(_dig(payload, DST_PATHS)):
            return "documentation example address (not real traffic)"
    return alert


def _normalize(rec: Any, sensor: str | None = None) -> dict | str:
    if isinstance(rec, str):
        rec = {"message": rec}
    if not isinstance(rec, dict):
        return "not a JSON object"

    # Suricata EVE wrapped in syslog: the message is (or ends with) the EVE JSON.
    message = rec.get("message")
    if isinstance(message, str) and "{" in message and "event_type" in message and message.rstrip().endswith("}"):
        try:
            inner = json.loads(message[message.index("{"):])
        except ValueError:
            inner = None
        if isinstance(inner, dict):
            return _normalize(inner, sensor or _sensor_of(rec))

    event_type = str(rec.get("event_type") or "").lower()
    if isinstance(rec.get("alert"), dict) and event_type in ("alert", "drop", ""):
        return _from_eve(rec, sensor)
    if event_type and "flow_id" in rec:
        return f"not an alert (Suricata {event_type} record)"

    line = _filterlog_line(rec)
    if line is not None:
        parsed = parse_filterlog(line)
        if isinstance(parsed, str):
            return parsed
        if _documentation(parsed["src_ip"]) or _documentation(parsed["dest_ip"]):
            return "documentation example address (not real traffic)"
        if not ltm._public(parsed["src_ip"]):
            # "in" is relative to the interface: an inbound block on the LAN side is a local client.
            return "blocked traffic from inside the network (not an attack from outside)"
        payload = {**rec, **{k: v for k, v in parsed.items() if v is not None}, "parsed_from": "pfSense filterlog"}
        return {"source": sensor or _sensor_of(rec) or "pfsense", "event_type": "firewall_block",
                "target": parsed["dest_ip"], "severity": "low", "payload": payload, "at": _when(rec),
                "merge_key": (parsed["src_ip"], parsed["dest_ip"], parsed["dest_port"], parsed["proto"])}

    src = _ip(_dig(rec, SRC_PATHS))
    dst = _ip(_dig(rec, DST_PATHS)) or _host(_dig(rec, DST_HOST_PATHS))
    signature = _dig(rec, TYPE_PATHS)
    if not (src and dst and signature):
        return "not an alert this console can read (needs a source IP, a destination and a signature or attack_type)"
    severity = str(rec.get("severity") or "").lower()
    own_type = event_type if re.fullmatch(r"[a-z0-9_.-]{1,40}", event_type or "") else "alert"
    return {"source": sensor or _sensor_of(rec) or "alerts", "event_type": own_type, "target": dst,
            "severity": severity if severity in SEVERITIES else "medium", "payload": _trim(rec), "at": _when(rec)}


def _sensor_of(rec: dict) -> str | None:
    for key in ("sensor", "sensor_name", "host", "hostname"):
        value = rec.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:64]
    return None


def _from_eve(rec: dict, sensor: str | None) -> dict | str:
    src, dst = _ip(rec.get("src_ip")), _ip(rec.get("dest_ip"))
    if not (src and dst):
        return "Suricata alert without src_ip / dest_ip"
    try:
        severity = EVE_SEVERITY.get(int(rec["alert"].get("severity")), "low")
    except (TypeError, ValueError):
        severity = "medium"
    # In EVE, "host" is the sensor's own name.
    return {"source": sensor or _sensor_of(rec) or "suricata", "event_type": "ids_alert", "target": dst,
            "severity": severity, "payload": _trim(rec), "at": _when(rec)}


# ---------------------------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------------------------
def check_rate(caller: str, records: int, now: float | None = None) -> None:
    """At most RECORDS_PER_MINUTE records per caller in any 60 seconds (per API process)."""
    if RECORDS_PER_MINUTE <= 0:
        return
    now = time.monotonic() if now is None else now
    with _lock:
        window = _rate.setdefault(caller, deque())
        while window and now - window[0][0] >= 60:
            window.popleft()
        used = sum(n for _, n in window)
        if used + records > RECORDS_PER_MINUTE:
            retry = max(1, int(60 - (now - window[0][0])) + 1) if window else 60
            raise IngestError(429, f"More than {RECORDS_PER_MINUTE} alerts a minute from this sender. Slow the forwarder down "
                                   "or batch for longer.", {"Retry-After": str(retry)})
        window.append((now, records))


def _fingerprint(rec: Any) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _already_seen(fp: str, now: float) -> bool:
    with _lock:
        while _seen_order and (now - _seen_order[0][1] > DEDUP_SECONDS or len(_seen_order) > DEDUP_MAX):
            old, _ = _seen_order.popleft()
            _seen.pop(old, None)
        return fp in _seen


def _remember(fps: list[str], now: float) -> None:
    with _lock:
        for fp in fps:
            if fp not in _seen:
                _seen[fp] = now
                _seen_order.append((fp, now))


def prune(db: Session, force: bool = False) -> int:
    """Delete ingested alerts past the retention period, then the oldest beyond the row cap.
    Runs at most once an hour per process unless forced. Event-driven monitoring events are kept."""
    now = time.time()
    if not force and now - _last_prune["at"] < PRUNE_EVERY_SECONDS:
        return 0
    _last_prune["at"] = now
    base = db.query(MonitoringEvent).filter(MonitoringEvent.status == STATUS)
    cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
    removed = base.filter(MonitoringEvent.created_at < cutoff).delete(synchronize_session=False)
    if MAX_ROWS > 0:
        edge = (db.query(MonitoringEvent.created_at).filter(MonitoringEvent.status == STATUS)
                .order_by(MonitoringEvent.created_at.desc()).offset(MAX_ROWS).limit(1).scalar())
        if edge is not None:
            removed += (db.query(MonitoringEvent).filter(MonitoringEvent.status == STATUS, MonitoringEvent.created_at <= edge)
                        .delete(synchronize_session=False))
    db.commit()
    return removed


# ---------------------------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------------------------
def ingest(db: Session, records: list, *, caller: str, sensor: str | None = None) -> dict:
    if len(records) > MAX_RECORDS:
        raise IngestError(413, f"{len(records)} alerts in one request; the limit is {MAX_RECORDS}. Send smaller batches.")
    check_rate(caller, len(records))

    now_dt = datetime.now(timezone.utc)
    oldest = now_dt - timedelta(days=RETENTION_DAYS)
    mono = time.monotonic()
    skipped: dict[str, int] = {}
    duplicates = merged = 0
    rows: list[MonitoringEvent] = []
    merges: dict[tuple, tuple[MonitoringEvent, dict]] = {}
    fingerprints: list[str] = []
    batch_fps: set[str] = set()

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    for rec in records:
        fp = _fingerprint(rec)
        if fp in batch_fps or _already_seen(fp, mono):
            duplicates += 1
            continue
        batch_fps.add(fp)
        alert = normalize(rec, sensor)
        if isinstance(alert, str):
            skip(alert)
            continue
        at = (alert["at"] or now_dt).astimezone(timezone.utc)
        if at > now_dt + FUTURE_SKEW:
            at = now_dt  # sensor clock ahead: keep the record's own timestamp in the payload
        if at < oldest:
            skip(f"older than the {RETENTION_DAYS}-day retention period")
            continue
        fingerprints.append(fp)

        key = alert.get("merge_key")
        if key and key in merges:  # the same blocked connection again in this batch: count it on one row
            row, payload = merges[key]
            payload["count"] = payload.get("count", 1) + 1
            payload["first_seen"] = min(payload["first_seen"], at.isoformat())
            payload["last_seen"] = max(payload["last_seen"], at.isoformat())
            row.created_at = max(row.created_at, at)
            merged += 1
            continue
        payload = alert["payload"]
        if key:
            payload = {**payload, "count": 1, "first_seen": at.isoformat(), "last_seen": at.isoformat()}
        row = MonitoringEvent(source=str(alert["source"])[:64], event_type=alert["event_type"],
                              target=str(alert["target"])[:255], severity=alert["severity"], status=STATUS,
                              payload=payload, created_at=at)
        if key:
            merges[key] = (row, payload)
        rows.append(row)

    if rows:  # merged counts were written into the rows' payload dicts above, before the insert
        db.add_all(rows)
        db.commit()
    _remember(fingerprints, mono)
    prune(db)
    return {
        "received": len(records),
        "stored": len(rows),
        "merged": merged,
        "duplicates": duplicates,
        "skipped": sum(skipped.values()),
        "skip_reasons": skipped,
    }
