def lookup_cve_for_service(service_name: str):
    """Service names alone don't identify a vulnerability, so no CVE is attached here.

    Earlier versions returned the first NVD keyword match or a static per-service CVE (e.g. any
    "http" service got CVE-2023-44487), which labelled hosts with CVEs they may not have.
    CVEs for an exact product version come from version_cves (NVD lookup by CPE); service-only
    matches are recorded by scan_correlator as possible CVEs for an analyst to verify.
    """
    return {"cve_id": None, "cvss_score": None, "severity": None}
