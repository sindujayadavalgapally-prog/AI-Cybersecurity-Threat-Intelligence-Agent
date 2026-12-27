from _future_ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from threatintel.agent import ThreatIntelAgent
from threatintel.config import Config


class AnalyzeRequest(BaseModel):
    source_name: str = Field(default="web_submission", min_length=1, max_length=200)
    log_text: str = ""
    report_text: str = ""


def create_app(cfg: Config) -> FastAPI:
    app = FastAPI(title=cfg.app.name)
    agent = ThreatIntelAgent(cfg)

    @app.get("/", response_class=PlainTextResponse)
    def index() -> str:
        return "AI Cybersecurity Threat Intelligence Agent API is running. Use /docs"

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/runs")
    def list_runs(limit: int = 25) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 100))
        return agent.db.list_runs(limit=safe_limit)

    @app.get("/api/runs/{run_id}/iocs")
    def get_run_iocs(run_id: int) -> list[dict[str, Any]]:
        if run_id < 1:
            raise HTTPException(status_code=400, detail="run_id must be a positive integer")
        return agent.db.get_run_iocs(run_id)

    @app.post("/api/analyze")
    def analyze(req: AnalyzeRequest) -> dict[str, Any]:
        try:
            return agent.run(
                log_text=req.log_text,
                report_text=req.report_text,
                source_name=req.source_name,
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    return app
