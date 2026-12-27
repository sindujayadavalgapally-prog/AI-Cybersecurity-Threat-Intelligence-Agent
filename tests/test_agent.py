from pathlib import Path
from threatintel.agent import ThreatIntelAgent
from threatintel.config import Config, AppConfig


def test_agent_end_to_end(tmp_path: Path) -> None:
    cfg = Config(
        app=AppConfig(
            name="Test Agent",
            db_path=str(tmp_path / "test.db"),
            reports_dir=str(tmp_path / "reports"),
        )
    )
    agent = ThreatIntelAgent(cfg)
    result = agent.run(
        log_text="Failed password from 185.220.101.4 powershell.exe -EncodedCommand AAA",
        report_text="Exploiting CVE-2024-9999 with hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        source_name="pytest_sample",
    )

    assert result["run_id"] == 1
    assert result["risk_score"] >= 50
    assert Path(result["report_path"]).exists()
    types = {i["type"] for i in result["iocs"]}
    assert {"ipv4", "sha256", "cve"}.issubset(types)

from pathlib import Path
from threatintel.agent import ThreatIntelAgent
from threatintel.config import Config, AppConfig


def test_agent_end_to_end(tmp_path: Path) -> None:
    cfg = Config(
        app=AppConfig(
            name="Test Agent",
            db_path=str(tmp_path / "test.db"),
            reports_dir=str(tmp_path / "reports"),
        )
    )
    agent = ThreatIntelAgent(cfg)
    result = agent.run(
        log_text="Failed password from 185.220.101.4 powershell.exe -EncodedCommand AAA",
        report_text="Exploiting CVE-2024-9999 with hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        source_name="pytest_sample",
    )

    assert result["run_id"] == 1
    assert result["risk_score"] >= 50
    assert Path(result["report_path"]).exists()
    types = {i["type"] for i in result["iocs"]}
    assert {"ipv4", "sha256", "cve"}.issubset(types)

