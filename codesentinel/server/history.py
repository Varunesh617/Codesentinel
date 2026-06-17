from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Generator, Optional

from codesentinel.models.report import Report


class ScanHistory:
    db_path: Path
    _lock: threading.Lock

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    files_scanned INTEGER NOT NULL DEFAULT 0,
                    total_findings INTEGER NOT NULL DEFAULT 0,
                    severity_json TEXT NOT NULL DEFAULT '{}',
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    report_json TEXT NOT NULL DEFAULT '{}'
                )
            """)

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def save_scan(self, report: Report) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO scan_history
                        (scan_id, timestamp, duration_ms, files_scanned, total_findings, severity_json, summary_json, report_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.summary.scan_id,
                        report.summary.timestamp.isoformat(),
                        report.summary.duration_ms,
                        report.summary.files_scanned,
                        report.summary.total_findings,
                        json.dumps(report.summary.severity_distribution.to_dict()),
                        json.dumps(report.summary.model_dump(mode="json")),
                        json.dumps(report.model_dump(mode="json")),
                    ),
                )

    def list_scans(self, limit: int = 20, offset: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT scan_id, timestamp, duration_ms, files_scanned, total_findings, severity_json
                    FROM scan_history
                    ORDER BY id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()
                return [dict(r) for r in rows]

    def get_scan(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM scan_history WHERE scan_id = ?", (scan_id,)
                ).fetchone()
                if row is None:
                    return None
                return dict(row)

    def get_report(self, scan_id: str) -> Optional[Report]:
        data = self.get_scan(scan_id)
        if data is None:
            return None
        try:
            report_dict = json.loads(data["report_json"])
            return Report(**report_dict)
        except (json.JSONDecodeError, Exception):
            return None

    def count(self) -> int:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute("SELECT COUNT(*) as cnt FROM scan_history").fetchone()
                return row["cnt"] if row else 0
