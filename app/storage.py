from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS edr_alerts (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    sha256_prefix TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    entropy REAL NOT NULL,
    chi_square REAL NOT NULL,
    velocity_eps REAL NOT NULL,
    risk_score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    reasons_json TEXT NOT NULL,
    source_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telemetry_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL,
    velocity_eps REAL NOT NULL,
    created_at TEXT NOT NULL
);
"""


class EdrStorage:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        if not self._initialized:
            conn.executescript(SCHEMA_SQL)
            conn.commit()
            self._initialized = True
        return conn

    def record_alert(self, finding: dict[str, Any], source_mode: str = "upload") -> dict[str, Any]:
        alert_id = f"edr-{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO edr_alerts (
                        id, filename, sha256_prefix, size_bytes, entropy, chi_square,
                        velocity_eps, risk_score, severity, status, reasons_json,
                        source_mode, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert_id,
                        finding["filename"],
                        finding["sha256_prefix"],
                        finding["size_bytes"],
                        finding["entropy"],
                        finding["chi_square"],
                        finding["velocity_eps"],
                        finding["risk_score"],
                        finding["severity"],
                        "OPEN",
                        json.dumps(finding["triggered_rules"]),
                        source_mode,
                        now,
                        now,
                    ),
                )
                conn.execute(
                    "INSERT INTO telemetry_events (event_type, detail, velocity_eps, created_at) VALUES (?, ?, ?, ?)",
                    (
                        f"ALERT_{finding['severity']}",
                        f"{finding['filename']} risk={finding['risk_score']} entropy={finding['entropy']}",
                        finding["velocity_eps"],
                        now,
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        return {**finding, "alert_id": alert_id, "status": "OPEN", "source_mode": source_mode, "created_at": now}

    def list_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(200, int(limit)))
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT id, filename, sha256_prefix, size_bytes, entropy, chi_square,
                           velocity_eps, risk_score, severity, status, reasons_json,
                           source_mode, created_at, updated_at
                    FROM edr_alerts
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
            finally:
                conn.close()
        return [
            {
                "alert_id": r["id"],
                "filename": r["filename"],
                "sha256_prefix": r["sha256_prefix"],
                "size_bytes": r["size_bytes"],
                "entropy": r["entropy"],
                "chi_square": r["chi_square"],
                "velocity_eps": r["velocity_eps"],
                "risk_score": r["risk_score"],
                "severity": r["severity"],
                "status": r["status"],
                "triggered_rules": json.loads(r["reasons_json"]),
                "source_mode": r["source_mode"],
                "created_at": r["created_at"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    def update_alert_status(self, alert_id: str, new_status: str) -> Optional[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "UPDATE edr_alerts SET status = ?, updated_at = ? WHERE id = ?",
                    (new_status, now, alert_id),
                )
                if cur.rowcount == 0:
                    return None
                conn.execute(
                    "INSERT INTO telemetry_events (event_type, detail, velocity_eps, created_at) VALUES (?, ?, ?, ?)",
                    (f"STATUS_{new_status}", f"alert={alert_id}", 0.0, now),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM edr_alerts WHERE id = ?", (alert_id,)).fetchone()
            finally:
                conn.close()
        if row is None:
            return None
        return {
            "alert_id": row["id"],
            "filename": row["filename"],
            "severity": row["severity"],
            "status": row["status"],
            "risk_score": row["risk_score"],
            "updated_at": row["updated_at"],
        }

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                total = conn.execute("SELECT COUNT(*) FROM edr_alerts").fetchone()[0]
                open_cnt = conn.execute("SELECT COUNT(*) FROM edr_alerts WHERE status = 'OPEN'").fetchone()[0]
                crit_cnt = conn.execute("SELECT COUNT(*) FROM edr_alerts WHERE severity = 'CRITICAL'").fetchone()[0]
                quarantined = conn.execute("SELECT COUNT(*) FROM edr_alerts WHERE status = 'QUARANTINED'").fetchone()[0]
            finally:
                conn.close()
        return {
            "total_alerts": total,
            "open_alerts": open_cnt,
            "critical_alerts": crit_cnt,
            "quarantined_alerts": quarantined,
        }
