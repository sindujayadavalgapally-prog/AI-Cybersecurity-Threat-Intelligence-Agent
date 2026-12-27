from _future_ import annotations

import httpx
from threatintel.config import FeedsConfig


def fetch_feed_notes(cfg: FeedsConfig) -> list[str]:
    """Fetches external threat feed snippets when enabled; otherwise returns safe offline notes."""
    if not cfg.enable_live_feeds or not cfg.urls:
        return [
            "Offline feed mode active: no external feeds queried.",
            "Baseline watch: SSH brute-force bursts and outbound script beacons.",
        ]

    notes: list[str] = []
    with httpx.Client(timeout=cfg.timeout_seconds) as client:
        for url in cfg.urls:
            try:
                resp = client.get(url)
                resp.raise_for_status()
                notes.append(f"[{url}] {resp.text[:400].strip()}")
            except Exception as exc:
                notes.append(f"[{url}] feed error: {exc}")
    return notes
