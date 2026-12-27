from _future_ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from threatintel.config import Config
from threatintel.db import ThreatDB
from threatintel.enrichment import enrich_ioc
from threatintel.feeds import fetch_feed_notes
from threatintel.llm import synthesize_assessment
from threatintel.log_analyzer import analyze_text


def _score_risk(behaviors: list[str], iocs: list[dict[str, Any]]) -> tuple[int, str]:
    score = min(40, len(behaviors) * 15)
    for ioc in iocs:
        t = ioc["type"]
        if t == "sha256":
            score += 20
        elif t == "cve":
            score += 12
        elif t == "ipv4":
            score += 8
        elif t == "domain":
            score += 6
    score = min(100, score)
    if score >= 75:
        severity = "CRITICAL"
    elif score >= 50:
        severity = "HIGH"
    elif score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"
    return score, severity


class ThreatIntelAgent:
    def _init_(self, cfg: Config) -> None:
        self.cfg = cfg
        self.db = ThreatDB(cfg.app.db_path)

    def run(
        self,
        log_text: str,
        report_text: str = "",
        source_name: str = "manual_input",
        output_path: Path | None = None,
    ) -> dict[str, Any]:
        combined = f"{log_text}\n\n{report_text}".strip()
        analysis = analyze_text(combined)
        behaviors = analysis["behaviors"]
        iocs = analysis["iocs"]

        for ioc in iocs:
            ioc["enrichment"] = enrich_ioc(ioc, self.cfg)

        feed_notes = fetch_feed_notes(self.cfg.feeds)
        llm_out = synthesize_assessment(self.cfg, behaviors, iocs, feed_notes)
        risk_score, severity = _score_risk(behaviors, iocs)

        reports_dir = Path(self.cfg.app.reports_dir)
        reports_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        report_file = output_path or (reports_dir / f"threat_report_{stamp}.md")

        markdown = self._render_markdown(
            source_name=source_name,
            risk_score=risk_score,
            severity=severity,
            behaviors=behaviors,
            iocs=iocs,
            feed_notes=feed_notes,
            summary=llm_out["summary"],
            recommendations=llm_out["recommendations"],
        )
        report_file.write_text(markdown, encoding="utf-8")

        run_id = self.db.save_run(
            source_name=source_name,
            risk_score=risk_score,
            severity=severity,
            summary=llm_out["summary"],
            report_path=str(report_file),
            iocs=iocs,
        )

        return {
            "run_id": run_id,
            "source_name": source_name,
            "risk_score": risk_score,
            "severity": severity,
            "behaviors": behaviors,
            "iocs": iocs,
            "feed_notes": feed_notes,
            "summary": llm_out["summary"],
            "recommendations": llm_out["recommendations"],
            "report_path": str(report_file),
        }

    def _render_markdown(
        self,
        source_name: str,
        risk_score: int,
        severity: str,
        behaviors: list[str],
        iocs: list[dict[str, Any]],
        feed_notes: list[str],
        summary: str,
        recommendations: list[str],
    ) -> str:
        lines = [
            f"# Threat Intelligence Report — {source_name}",
            "",
            f"- *Severity:* {severity}",
            f"- *Risk Score:* {risk_score}/100",
            f"- *Detected Behaviors:* {', '.join(behaviors) if behaviors else 'None'}",
            "",
            "## Executive Summary",
            summary,
            "",
            "## Extracted IoCs",
            "| Type | Value | Confidence | Reputation |",
            "| --- | --- | --- | --- |",
        ]
        for ioc in iocs:
            rep = ioc.get("enrichment", {}).get("reputation", "unknown")
            lines.append(f"| {ioc['type']} | {ioc['value']} | {ioc['confidence']} | {rep} |")
        if not iocs:
            lines.append("| - | No IoCs extracted | - | - |")

        lines.extend(["", "## Recommended Actions"])
        for rec in recommendations:
            lines.append(f"- {rec}")

        lines.extend(["", "## Feed Notes"])
        for note in feed_notes:
            lines.append(f"- {note}")

        return "\n".join(lines) + "\n"
