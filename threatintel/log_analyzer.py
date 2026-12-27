from _future_ import annotations

import ipaddress
import re
from dataclasses import dataclass, field


IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|gov|edu)\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

SUSPICIOUS_PATTERNS = {
    "brute_force": re.compile(r"(failed password|authentication failure|invalid user)", re.I),
    "powershell_exec": re.compile(r"(powershell\.exe|encodedcommand|-enc\b|invoke-webrequest)", re.I),
    "c2_beacon": re.compile(r"(beacon|cobalt|meterpreter|reverse_shell|exfil)", re.I),
    "privilege_escalation": re.compile(r"(sudoers|mimikatz|lsass|whoami /priv)", re.I),
}


@dataclass
class ExtractedIOC:
    type: str
    value: str
    confidence: int = 60
    tags: list[str] = field(default_factory=list)


def _is_public_ipv4(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
        return isinstance(ip, ipaddress.IPv4Address) and not (
            ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast
        )
    except ValueError:
        return False


def analyze_text(text: str) -> dict:
    detected_behaviors: list[str] = []
    for label, pattern in SUSPICIOUS_PATTERNS.items():
        if pattern.search(text):
            detected_behaviors.append(label)

    seen: set[tuple[str, str]] = set()
    iocs: list[ExtractedIOC] = []

    def add_ioc(ioc_type: str, value: str, confidence: int, tags: list[str]) -> None:
        key = (ioc_type, value.lower())
        if key in seen:
            return
        seen.add(key)
        iocs.append(ExtractedIOC(type=ioc_type, value=value, confidence=confidence, tags=tags))

    for match in IPV4_RE.findall(text):
        if _is_public_ipv4(match):
            add_ioc("ipv4", match, 70, ["network", *detected_behaviors[:2]])

    for match in DOMAIN_RE.findall(text):
        if match.lower() not in {"example.com", "localhost.localdomain"}:
            add_ioc("domain", match.lower(), 65, ["dns", *detected_behaviors[:2]])

    for match in SHA256_RE.findall(text):
        add_ioc("sha256", match.lower(), 90, ["malware", "file-hash"])

    for match in CVE_RE.findall(text):
        add_ioc("cve", match.upper(), 85, ["vulnerability"])

    return {
        "behaviors": detected_behaviors,
        "iocs": [
            {
                "type": i.type,
                "value": i.value,
                "confidence": i.confidence,
                "tags": i.tags,
            }
            for i in iocs
        ],
    }
