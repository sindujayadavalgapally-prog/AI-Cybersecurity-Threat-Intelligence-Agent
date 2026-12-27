### main.py
```python
from _future_ import annotations

import argparse
from pathlib import Path

from threatintel.agent import ThreatIntelAgent
from threatintel.config import load_config


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AI Cybersecurity Threat Intelligence Agent CLI"
    )
    parser.add_argument(
        "--config",
        default="threatintel.yaml",
        help="Path to threatintel.yaml",
    )
    parser.add_argument(
        "--logs",
        default="data/sample_logs.txt",
        help="Path to log file to analyze",
    )
    parser.add_argument(
        "--report-input",
        default="data/sample_threat_report.txt",
        help="Path to threat report text file",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional explicit output Markdown report path",
    )
    return parser
def main() -> None:
    args = build_parser().parse_args()
    cfg = load_config(args.config)
    agent = ThreatIntelAgent(cfg)

    log_text = Path(args.logs).read_text(encoding="utf-8") if Path(args.logs).exists() else ""
    report_text = (
        Path(args.report_input).read_text(encoding="utf-8")
        if Path(args.report_input).exists()
        else ""
    )

    result = agent.run(
        log_text=log_text,
        report_text=report_text,
        source_name=f"{Path(args.logs).name} + {Path(args.report_input).name}",
        output_path=Path(args.output) if args.output else None,
    )

    print(f"Run ID: {result['run_id']}")
    print(f"IoCs extracted: {len(result['iocs'])}")
    print(f"Risk score: {result['risk_score']}/100 ({result['severity']})")
    print(f"Report saved: {result['report_path']}")


if _name_ == "_main_":
    main()
