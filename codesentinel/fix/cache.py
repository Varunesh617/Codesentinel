from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Optional

from codesentinel.models.finding import Finding
from codesentinel.utils.logger import logger


class FixCache:
    def __init__(self, cache_dir: Path) -> None:
        self.db_path = cache_dir / "fix_cache.db"
        cache_dir.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._hits = 0
        self._misses = 0

    def _init_db(self) -> None:
        try:
            self.conn = sqlite3.connect(str(self.db_path))
            self.conn.execute(
                """CREATE TABLE IF NOT EXISTS fix_cache (
                    key TEXT PRIMARY KEY,
                    fix_code TEXT NOT NULL,
                    finding_title TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    hit_count INTEGER DEFAULT 1,
                    pattern_key TEXT
                )"""
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_title ON fix_cache(finding_title)"
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pattern ON fix_cache(pattern_key)"
            )
            self.conn.commit()
        except Exception:
            self.conn = sqlite3.connect(":memory:")
            self.conn.execute(
                """CREATE TABLE IF NOT EXISTS fix_cache (
                    key TEXT PRIMARY KEY, fix_code TEXT, finding_title TEXT,
                    provider TEXT, created_at REAL, hit_count INTEGER, pattern_key TEXT
                )"""
            )
            self.conn.commit()

    def get(self, finding: Finding, code_lines: list[str], provider: str = "") -> str | None:
        result = self._lookup(self._exact_key(finding, code_lines))
        if result:
            self._hits += 1
            self._increment_hit_count(self._exact_key(finding, code_lines))
            return result

        result = self._lookup(self._fuzzy_key(finding, code_lines))
        if result:
            self._hits += 1
            return result

        pattern_key = self._pattern_key(finding, code_lines)
        result = self._lookup(pattern_key)
        if result:
            self._hits += 1
            return result

        self._misses += 1
        return None

    def set(self, finding: Finding, code_lines: list[str], fix_code: str, provider: str = "") -> None:
        now = time.time()
        for key_fn in (self._exact_key, self._fuzzy_key, self._pattern_key):
            key = key_fn(finding, code_lines)
            try:
                self.conn.execute(
                    """INSERT OR REPLACE INTO fix_cache
                       (key, fix_code, finding_title, provider, created_at, hit_count)
                       VALUES (?, ?, ?, ?, ?, 1)""",
                    (key, fix_code, finding.title, provider, now),
                )
            except Exception:
                pass
        self.conn.commit()

    def stats(self) -> dict:
        return {"hits": self._hits, "misses": self._misses}

    def _exact_key(self, finding: Finding, code_lines: list[str]) -> str:
        start = max(0, finding.line - 3)
        end = min(len(code_lines), finding.line + 3)
        window = "\n".join(code_lines[start:end])
        raw = f"{window}:::{finding.title}:::{finding.file}:::{finding.line}"
        return "exact:" + hashlib.sha256(raw.encode()).hexdigest()[:32]

    def _fuzzy_key(self, finding: Finding, code_lines: list[str]) -> str:
        start = max(0, finding.line - 5)
        end = min(len(code_lines), finding.line + 5)
        window = "\n".join(code_lines[start:end])
        normalized = self._normalize_code(window)
        raw = f"{normalized}:::{finding.title}"
        return "fuzzy:" + hashlib.sha256(raw.encode()).hexdigest()[:32]

    def _pattern_key(self, finding: Finding, code_lines: list[str]) -> str:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        pattern = self._normalize_code(line)
        raw = f"{pattern}:::{finding.title}"
        return "pat:" + hashlib.sha256(raw.encode()).hexdigest()[:32]

    def _normalize_code(self, code: str) -> str:
        code = re.sub(r'\b[a-zA-Z_][a-zA-Z0-9_]*\b', 'V', code)
        code = re.sub(r'["\'][^"\']*["\']', '"S"', code)
        code = re.sub(r'\b\d+\b', 'N', code)
        code = re.sub(r'\s+', ' ', code)
        return code.strip()

    def _lookup(self, key: str) -> str | None:
        try:
            row = self.conn.execute(
                "SELECT fix_code FROM fix_cache WHERE key = ?", (key,)
            ).fetchone()
            return row[0] if row else None
        except Exception:
            return None

    def _increment_hit_count(self, key: str) -> None:
        try:
            self.conn.execute(
                "UPDATE fix_cache SET hit_count = hit_count + 1 WHERE key = ?", (key,)
            )
            self.conn.commit()
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass
        finally:
            self.conn = None
