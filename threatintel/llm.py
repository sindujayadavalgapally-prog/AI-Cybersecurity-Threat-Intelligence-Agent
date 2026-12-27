from _future_ import annotations

import json
import httpx
from threatintel.config import Config


def synthesize_assessment(
    cfg: Config,
    behaviors: list[str],
    iocs: list[dict],
    feed_notes: list[str],
) -> dict:
    """Uses an OpenAI-compatible chat endpoint if configured, otherwise deterministic heuristic synthesis."""
    api_key = cfg.openai_api_key
    if cfg.llm.provider == "openai_compatible" and api_key:
        prompt = {
            "behaviors": behaviors,
            "ioc_count": len(iocs),
            "sample_iocs": iocs[:15],
            "feed_notes": feed_notes[:5],
        }
        try:
            url = f"{cfg.llm.base_url.rstrip('/')}/chat/completions"
            payload = {
                "model": cfg.llm.model,
                "temperature": 0.2,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are a SOC threat intelligence analyst. Return JSON with keys: "
                            "summary (string), recommendations (list of strings)."
                        ),
                    },
                    {"role": "user", "content": json.dumps(prompt)},
                ],
            }
            resp = httpx.post(
                url,
                headers={"Authorization": f"Bearer {api_key}"},
                json=payload,
                timeout=cfg.llm.timeout_seconds,
            )
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            if "summary" in parsed and "recommendations" in parsed:
                return parsed
        except Exception:
            pass

    behavior_text = ", ".join(behaviors) if behaviors else "no explicit behavioral signatures"
    summary = (
        f"Extracted {len(iocs)} IoCs with {behavior_text}. "
        f"Prioritize containment for external IPs, hashes, and referenced CVEs."
    )
    recommendations = [
        "Block high-confidence malicious IPs and domains at perimeter firewalls and DNS.",
        "Quarantine hosts matching SHA-256 indicators and collect memory/process artifacts.",
        "Validate patching and compensating controls for any referenced CVEs.",
        "Audit authentication logs for lateral movement following failed login bursts.",
    ]
    return {"summary": summary, "recommendations": recommendations}
