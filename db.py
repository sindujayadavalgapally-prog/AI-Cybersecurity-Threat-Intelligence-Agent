from _future_ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    source_name TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    report_path TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    tags_json TEXT NOT NULL,
    enrichment_json TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(id)
);
"""


class ThreatDB:
    def _init_(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def save_run(
        self,
        source_name: str,
        risk_score: int,
        severity: str,
        summary: str,
        report_path: str,
        iocs: list[dict[str, Any]],
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO runs (source_name, risk_score, severity, summary, report_path)
                VALUES (?, ?, ?, ?, ?)
                """,
                (source_name, risk_score, severity, summary, report_path),
            )
            run_id = int(cur.lastrowid)
            for item in iocs:
                conn.execute(
                    """
                    INSERT INTO iocs (run_id, ioc_type, value, confidence, tags_json, enrichment_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        item["type"],
                        item["value"],
                        int(item.get("confidence", 50)),
                        json.dumps(item.get("tags", [])),
                        json.dumps(item.get("enrichment", {})),
                    ),
                )
            return run_id

    def list_runs(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_run_iocs(self, run_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM iocs WHERE run_id = ? ORDER BY id ASC", (run_id,)
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["tags"] = json.loads(d.pop("tags_json"))
                d["enrichment"] = json.loads(d.pop("enrichment_json"))
                result.append(d)
            return result
