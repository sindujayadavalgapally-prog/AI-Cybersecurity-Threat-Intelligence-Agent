from _future_ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import os
import yaml


@dataclass
class AppConfig:
    name: str = "AI Cybersecurity Threat Intelligence Agent"
    db_path: str = "data/threatintel.db"
    reports_dir: str = "reports"


@dataclass
class FeedsConfig:
    timeout_seconds: int = 10
    enable_live_feeds: bool = False
    urls: list[str] = field(default_factory=list)


@dataclass
class EnrichmentConfig:
    enable_live_lookup: bool = False
    abuseipdb_api_key_env: str = "ABUSEIPDB_API_KEY"
    virustotal_api_key_env: str = "VT_API_KEY"


@dataclass
class LLMConfig:
    provider: str = "heuristic"
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    api_key_env: str = "OPENAI_API_KEY"
    timeout_seconds: int = 20


@dataclass
class Config:
    app: AppConfig = field(default_factory=AppConfig)
    feeds: FeedsConfig = field(default_factory=FeedsConfig)
    enrichment: EnrichmentConfig = field(default_factory=EnrichmentConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)

    @property
    def openai_api_key(self) -> str | None:
        return os.getenv(self.llm.api_key_env)

    @property
    def abuseipdb_api_key(self) -> str | None:
        return os.getenv(self.enrichment.abuseipdb_api_key_env)

    @property
    def vt_api_key(self) -> str | None:
        return os.getenv(self.enrichment.virustotal_api_key_env)


def load_config(path: str | Path = "threatintel.yaml") -> Config:
    cfg_path = Path(path)
    if not cfg_path.exists():
        return Config()

    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    return Config(
        app=AppConfig(**(raw.get("app") or {})),
        feeds=FeedsConfig(**(raw.get("feeds") or {})),
        enrichment=EnrichmentConfig(**(raw.get("enrichment") or {})),
        llm=LLMConfig(**(raw.get("llm") or {})),
    )
