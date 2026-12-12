"""SQLite alert storage. All queries are parameterized; nothing user-supplied is
formatted into SQL."""
from __future__ import annotations

import json
import sqlite3
from typing import List, Optional

from .events import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    detector  TEXT NOT NULL,
    severity  TEXT NOT NULL,
    src       TEXT NOT NULL,
    dst       TEXT NOT NULL,
    summary   TEXT NOT NULL,
    technique TEXT,
    details   TEXT,
    acked     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
"""


class AlertStore:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def add(self, a: Alert) -> int:
        cur = self.conn.execute(
            "INSERT INTO alerts (ts, detector, severity, src, dst, summary, technique, details) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (a.ts, a.detector, a.severity, a.src, a.dst, a.summary, a.technique,
             json.dumps(a.details, default=str)))
        self.conn.commit()
        return cur.lastrowid

    def recent(self, limit: int = 200, severity: Optional[str] = None,
               detector: Optional[str] = None, include_acked: bool = True) -> List[dict]:
        sql, args = "SELECT * FROM alerts WHERE 1=1", []
        if severity:
            sql += " AND severity = ?"
            args.append(severity)
        if detector:
            sql += " AND detector = ?"
            args.append(detector)
        if not include_acked:
            sql += " AND acked = 0"
        sql += " ORDER BY ts DESC LIMIT ?"
        args.append(int(limit))
        rows = [dict(r) for r in self.conn.execute(sql, args)]
        for r in rows:
            r["details"] = json.loads(r["details"] or "{}")
        return rows

    def counts(self) -> List[dict]:
        rows = self.conn.execute(
            "SELECT detector, severity, COUNT(*) AS n FROM alerts GROUP BY detector, severity")
        return [dict(r) for r in rows]

    def ack(self, alert_id: int) -> None:
        self.conn.execute("UPDATE alerts SET acked = 1 WHERE id = ?", (int(alert_id),))
        self.conn.commit()
