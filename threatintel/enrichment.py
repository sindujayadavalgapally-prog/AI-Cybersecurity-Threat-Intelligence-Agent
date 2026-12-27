from _future_ import annotations

from typing import Any
import httpx
from threatintel.config import Config


def enrich_ioc(ioc: dict[str, Any], cfg: Config) -> dict[str, Any]:
    ioc_type = ioc["type"]
    value = ioc["value"]

    enrichment: dict[str, Any] = {
        "mode": "heuristic",
        "reputation": "unknown",
        "notes": [],
    }

    if ioc_type == "ipv4":
        enrichment["reputation"] = "suspicious"
        enrichment["notes"].append("Public IPv4 observed in telemetry")
        if cfg.enrichment.enable_live_lookup and cfg.abuseipdb_api_key:
            try:
                resp = httpx.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": value, "maxAgeInDays": 90},
                    headers={"Key": cfg.abuseipdb_api_key, "Accept": "application/json"},
                    timeout=10,
                )
                resp.raise_for_status()
                data = resp.json().get("data", {})
                enrichment["mode"] = "abuseipdb"
                enrichment["abuse_confidence_score"] = data.get("abuseConfidenceScore")
                enrichment["country_code"] = data.get("countryCode")
            except Exception as exc:
                enrichment["notes"].append(f"AbuseIPDB lookup failed: {exc}")

    elif ioc_type == "sha256":
        enrichment["reputation"] = "high_risk"
        enrichment["notes"].append("SHA-256 artifact requires sandbox detonation")
        if cfg.enrichment.enable_live_lookup and cfg.vt_api_key:
            try:
                resp = httpx.get(
                    f"https://www.virustotal.com/api/v3/files/{value}",
                    headers={"x-apikey": cfg.vt_api_key},
                    timeout=10,
                )
                resp.raise_for_status()
                stats = (
                    resp.json()
                    .get("data", {})
                    .get("attributes", {})
                    .get("last_analysis_stats", {})
                )
                enrichment["mode"] = "virustotal"
                enrichment["malicious_engines"] = stats.get("malicious", 0)
            except Exception as exc:
                enrichment["notes"].append(f"VirusTotal lookup failed: {exc}")

    elif ioc_type == "cve":
        enrichment["reputation"] = "advisory"
        enrichment["notes"].append("Verify vendor patch status and EPSS/KEV exposure")

    elif ioc_type == "domain":
        enrichment["reputation"] = "monitor"
        enrichment["notes"].append("Check passive DNS and sinkhole/blocklist coverage")

    return enrichment
