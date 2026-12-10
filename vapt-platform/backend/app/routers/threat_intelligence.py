from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.asset import Asset
from app.models.finding import Finding
from app.models.operations import MonitoringEvent, SecurityIncident
from app.models.scan import Scan
from app.models.user import User
from app.schemas.threat_intelligence import AttackMapResponse, ThreatIntelFeedResponse, ThreatIntelSummary
from app.services.security import get_current_user
from app.services.threat_intelligence import (
    build_external_event_feed,
    build_attack_map_data,
    build_threat_feed,
    fetch_abusech_events,
    fetch_urlhaus_recent,
    filter_threat_feed,
    threat_intel_summary,
)

router = APIRouter(prefix="/threat-intelligence", tags=["Threat Intelligence"])


@router.get("/summary", response_model=ThreatIntelSummary)
def get_threat_intelligence_summary(db: Session = Depends(get_db)):
    findings = db.query(Finding).all()
    scans = db.query(Scan).all()
    scan_map = {str(scan.id): scan for scan in scans}
    feed = build_threat_feed(findings, scan_map)
    abusech_status, abusech_events = fetch_abusech_events()
    urlhaus_status, urlhaus_rows = fetch_urlhaus_recent()
    external_events = build_external_event_feed(findings, abusech_events, urlhaus_rows)
    external_status = "connected" if external_events else ("connected" if abusech_status == "connected" or urlhaus_status == "connected" else "unavailable")
    return ThreatIntelSummary(
        **threat_intel_summary(feed),
        misp_status=abusech_status,
        misp_events=abusech_events,
        external_feed_status=external_status,
        external_events=external_events,
    )


@router.get("/feed", response_model=ThreatIntelFeedResponse)
def get_threat_intelligence_feed(
    severity: str | None = Query(default=None),
    source: str | None = Query(default=None),
    exploited_only: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    findings = db.query(Finding).all()
    scans = db.query(Scan).all()
    scan_map = {str(scan.id): scan for scan in scans}
    feed = build_threat_feed(findings, scan_map)
    filtered_feed = filter_threat_feed(feed, severity=severity, source=source, exploited_only=exploited_only)
    return ThreatIntelFeedResponse(total=len(filtered_feed), items=filtered_feed)


@router.get("/attack-map", response_model=AttackMapResponse)
def get_attack_map_data(db: Session = Depends(get_db)):
    findings = db.query(Finding).all()
    scans = db.query(Scan).all()
    assets = db.query(Asset).all()
    monitoring_events = db.query(MonitoringEvent).all()
    incidents = db.query(SecurityIncident).all()
    _, abusech_events = fetch_abusech_events(limit=100)
    return AttackMapResponse(
        **build_attack_map_data(
            findings=findings,
            scans=scans,
            assets=assets,
            monitoring_events=monitoring_events,
            incidents=incidents,
            ti_events=abusech_events,
        )
    )


@router.get("/attack-map/data")
@router.get("/v1/attack-map/data")
def get_attack_map_dashboard(
    time_range: str = Query(default="24h"),
    db: Session = Depends(get_db)
):
    from app.services.threat_intelligence import build_attack_map_dashboard_data
    return build_attack_map_dashboard_data(db, time_range=time_range)


@router.get("/exposure")
def cve_exposure(db: Session = Depends(get_db)):
    """CVEs in open findings, prioritised by CISA KEV (exploited in the wild) and FIRST EPSS."""
    from app.services.intel import exposure

    return exposure(db)


@router.get("/kev/recent")
def kev_recent_additions(days: int = Query(default=30, ge=1, le=365), db: Session = Depends(get_db)):
    from app.services.intel import kev_recent

    return kev_recent(db, days)


@router.get("/today")
def vulnerabilities_today(kev_days: int = Query(default=3, ge=1, le=14), db: Session = Depends(get_db)):
    """Today's vulnerability news: new CISA KEV entries, Microsoft's latest release, NVD's last 24 hours."""
    from app.services.intel_today import today_feed

    return today_feed(db, kev_days)


@router.get("/lookup")
def indicator_lookup(q: str = Query(min_length=2, max_length=255), db: Session = Depends(get_db)):
    """Reputation and exposure for an IP or domain from real sources, with the verdict's reasons."""
    from app.services.intel import lookup

    return lookup(db, q)


@router.get("/sources")
def intel_sources():
    from app.services.intel import sources_status

    return sources_status()


@router.get("/live-map")
def live_threat_map(window: str = Query(default="7d", pattern="^(24h|7d|30d)$")):
    """Real global threat telemetry (DShield, Feodo Tracker, optional ThreatFox), geolocated.

    Declared before the catch-all target route below so it isn't swallowed by it.
    """
    from app.services.live_threat_map import get_live_map

    return get_live_map(window)


@router.get("/live-map/country/{cc}")
def live_threat_map_country(cc: str, window: str = Query(default="7d", pattern="^(24h|7d|30d)$")):
    """For one country (ISO 3166-1 alpha-2): attack types launched from it (DShield per-IP logs) and
    organisations in it claimed by ransomware groups (ransomware.live). Real data only."""
    from fastapi import HTTPException

    from app.services.live_threat_map import country_detail

    if not (len(cc) == 2 and cc.isalpha()):
        raise HTTPException(status_code=400, detail="Use a two-letter country code, e.g. US.")
    return country_detail(cc, window)


@router.get("/live-map/country/{cc}/attacks")
def live_threat_map_country_attacks(
    cc: str,
    days: int = Query(default=365, ge=1, le=365),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Attacks aimed at one country (ISO 3166-1 alpha-2), newest first: attack type, source IP and
    country, destination IP and host name, time and data source. Real records only: IDS / firewall
    events sent to this console, failed sign-ins to it and ransomware.live claims. A field no source
    supplies is left empty, and `field_notes` / `sources` say why and what could fill it."""
    from fastapi import HTTPException

    from app.services.country_attacks import country_attacks
    from app.services.security import effective_role
    from app.services.tenancy import is_platform_user

    if not (len(cc) == 2 and cc.isascii() and cc.isalpha()):
        raise HTTPException(status_code=400, detail="Use a two-letter country code, e.g. ET.")
    # Monitoring events and the audit log are the operator's data, for its analysts and admins only.
    first_party = is_platform_user(current_user) and effective_role(current_user) in {"admin", "analyst"}
    return country_attacks(db, cc, days=days, limit=limit, first_party=first_party)


@router.get("/live-map/source/{ip}")
def live_threat_map_source(ip: str):
    """What one attacking IP did on the DShield sensors: ports hit, inferred attack types, last activity."""
    import ipaddress

    from fastapi import HTTPException

    from app.services.live_threat_map import source_activity

    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Not an IP address.") from exc
    return source_activity(ip)


@router.get("/{target:path}")
def get_target_threat_intelligence(target: str, db: Session = Depends(get_db)):
    from app.services.threat_intelligence import get_target_threat_intel
    return get_target_threat_intel(db, target)
