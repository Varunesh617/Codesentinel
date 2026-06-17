from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from codesentinel.utils.hashing import file_hash, hash_file_fast
from codesentinel.utils.logger import logger

if TYPE_CHECKING:
    from codesentinel.scanners.discovery import FileInfo


class ScanCache:
    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = cache_dir / "cache.db"
        self.conn: Optional[sqlite3.Connection] = None
        self._scan_path: Optional[Path] = None
        self._init_db()

    def __del__(self) -> None:
        self.close()

    def _init_db(self) -> None:
        try:
            conn = sqlite3.connect(str(self.db_path))
            conn.execute(
                """CREATE TABLE IF NOT EXISTS file_cache (
                    path TEXT PRIMARY KEY,
                    hash TEXT NOT NULL,
                    mtime REAL NOT NULL,
                    scan_id TEXT,
                    cached_at REAL NOT NULL
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS scan_meta (
                    scan_id TEXT PRIMARY KEY,
                    timestamp REAL NOT NULL,
                    files INTEGER NOT NULL,
                    findings INTEGER NOT NULL
                )"""
            )
            conn.commit()
            self.conn = conn
        except Exception as e:
            logger.warning("Cache init failed (using in-memory): %s", e)
            conn2 = sqlite3.connect(":memory:")
            conn2.execute(
                "CREATE TABLE IF NOT EXISTS file_cache (path TEXT PRIMARY KEY, hash TEXT, mtime REAL, scan_id TEXT, cached_at REAL)"
            )
            conn2.execute(
                "CREATE TABLE IF NOT EXISTS scan_meta (scan_id TEXT PRIMARY KEY, timestamp REAL, files INTEGER, findings INTEGER)"
            )
            conn2.commit()
            self.conn = conn2

    def get_changed_files(self, files: list[FileInfo]) -> list[FileInfo]:
        changed = []
        for f in files:
            try:
                cached = self.conn.execute(
                    "SELECT hash, mtime FROM file_cache WHERE path = ?", (f.rel_path,)
                ).fetchone()

                if cached:
                    current_hash = hash_file_fast(f.path)
                    cached_hash = cached[0]
                    cached_mtime = cached[1]
                    current_mtime = f.path.stat().st_mtime

                    if current_hash != cached_hash or abs(current_mtime - cached_mtime) > 0.001:
                        changed.append(f)
                else:
                    changed.append(f)
            except Exception:
                changed.append(f)

        return changed

    def save_scan_metadata(self, scan_id: str, files: list[FileInfo]) -> None:
        timestamp = time.time()
        try:
            for f in files:
                try:
                    fhash = hash_file_fast(f.path)
                    mtime = f.path.stat().st_mtime
                    self.conn.execute(
                        "INSERT OR REPLACE INTO file_cache (path, hash, mtime, scan_id, cached_at) VALUES (?, ?, ?, ?, ?)",
                        (f.rel_path, fhash, mtime, scan_id, timestamp),
                    )
                except Exception:
                    pass
            self.conn.commit()
        except Exception as e:
            logger.warning("Cache save failed: %s", e)

    def get_previous_scan_id(self) -> Optional[str]:
        try:
            row = self.conn.execute(
                "SELECT scan_id FROM scan_meta ORDER BY timestamp DESC LIMIT 1"
            ).fetchone()
            return row[0] if row else None
        except Exception:
            return None

    def clear(self) -> None:
        try:
            self.conn.execute("DELETE FROM file_cache")
            self.conn.execute("DELETE FROM scan_meta")
            self.conn.commit()
            logger.info("Cache cleared")
        except Exception as e:
            logger.warning("Cache clear failed: %s", e)

    def _report_cache_key(self) -> str:
        """Generate a cache key scoped to the scan path to avoid cross-path collisions."""
        import hashlib
        path_str = str(getattr(self, '_scan_path', Path.cwd()).resolve())
        return f"report_{hashlib.sha256(path_str.encode()).hexdigest()[:16]}"

    def save_report(self, report_dict: dict) -> None:
        try:
            self.conn.execute(
                """CREATE TABLE IF NOT EXISTS report_cache (
                    key TEXT PRIMARY KEY,
                    json_blob TEXT NOT NULL,
                    timestamp REAL NOT NULL
                )"""
            )
            self.conn.execute(
                "INSERT OR REPLACE INTO report_cache (key, json_blob, timestamp) VALUES (?, ?, ?)",
                (self._report_cache_key(), json.dumps(report_dict), time.time()),
            )
            self.conn.commit()
        except Exception as e:
            logger.warning("Failed to cache report: %s", e)

    def load_report(self) -> Optional[dict]:
        try:
            self.conn.execute(
                """CREATE TABLE IF NOT EXISTS report_cache (
                    key TEXT PRIMARY KEY,
                    json_blob TEXT NOT NULL,
                    timestamp REAL NOT NULL
                )"""
            )
            row = self.conn.execute(
                "SELECT json_blob FROM report_cache WHERE key = ?", (self._report_cache_key(),)
            ).fetchone()
            if row:
                return json.loads(row[0])
            return None
        except Exception as e:
            logger.warning("Failed to load cached report: %s", e)
            return None

    def clear_report(self) -> None:
        try:
            self.conn.execute("DELETE FROM report_cache")
            self.conn.commit()
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    def __enter__(self) -> ScanCache:
        return self

    def __exit__(self, *args) -> None:
        self.close()
