"""SQLite persistence for cases and reconstruction results."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from ..models import Case, ReconstructionResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observations (
    case_id TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    source_type TEXT,
    json TEXT NOT NULL,
    PRIMARY KEY (case_id, observation_id)
);
CREATE TABLE IF NOT EXISTS events (
    case_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT,
    json TEXT NOT NULL,
    PRIMARY KEY (case_id, event_id)
);
CREATE TABLE IF NOT EXISTS constraints (
    case_id TEXT NOT NULL,
    constraint_id TEXT NOT NULL,
    kind TEXT,
    json TEXT NOT NULL,
    PRIMARY KEY (case_id, constraint_id)
);
CREATE TABLE IF NOT EXISTS reconstructions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    profile TEXT NOT NULL,
    created_at TEXT NOT NULL,
    json TEXT NOT NULL
);
"""


class SqliteStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        self.conn = sqlite3.connect(self.path)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "SqliteStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def save_case(self, case: Case) -> None:
        now = datetime.now(timezone.utc).isoformat()
        cur = self.conn
        cur.execute(
            "INSERT OR REPLACE INTO cases(case_id, created_at, json) VALUES (?,?,?)",
            (case.case_id, now, case.model_dump_json()),
        )
        cur.execute("DELETE FROM observations WHERE case_id=?", (case.case_id,))
        cur.execute("DELETE FROM events WHERE case_id=?", (case.case_id,))
        cur.execute("DELETE FROM constraints WHERE case_id=?", (case.case_id,))
        for o in case.observations:
            cur.execute(
                "INSERT OR REPLACE INTO observations(case_id, observation_id, source_type, json) VALUES (?,?,?,?)",
                (case.case_id, o.observation_id, o.source_type.value, o.model_dump_json()),
            )
        for e in case.events:
            cur.execute(
                "INSERT OR REPLACE INTO events(case_id, event_id, event_type, json) VALUES (?,?,?,?)",
                (case.case_id, e.event_id, e.event_type.value, e.model_dump_json()),
            )
        for c in case.constraints:
            cur.execute(
                "INSERT OR REPLACE INTO constraints(case_id, constraint_id, kind, json) VALUES (?,?,?,?)",
                (case.case_id, c.constraint_id, c.kind.value, c.model_dump_json()),
            )
        self.conn.commit()

    def load_case(self, case_id: str) -> Case | None:
        row = self.conn.execute("SELECT json FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not row:
            return None
        return Case.model_validate_json(row[0])

    def save_result(self, result: ReconstructionResult) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT INTO reconstructions(case_id, profile, created_at, json) VALUES (?,?,?,?)",
            (result.case_id, result.profile.value, now, result.model_dump_json()),
        )
        self.conn.commit()

    def list_cases(self) -> list[str]:
        return [r[0] for r in self.conn.execute("SELECT case_id FROM cases ORDER BY case_id")]
