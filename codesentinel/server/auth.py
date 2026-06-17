from __future__ import annotations

import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Generator, Optional

import bcrypt


@dataclass
class User:
    id: int
    username: str
    role: str  # "admin" or "user"


@dataclass
class Session:
    token: str
    user_id: int
    username: str
    role: str
    expires_at: float


class AuthDB:
    db_path: Path
    _lock: threading.RLock

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._init_db()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    created_at TEXT NOT NULL DEFAULT (datetime('now'))
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    expires_at REAL NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id)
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

    def register(self, username: str, password: str) -> User:
        if not username or len(username) < 2:
            raise ValueError("Username must be at least 2 characters")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters")

        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

        with self._lock:
            with self._connect() as conn:
                try:
                    cursor = conn.execute(
                        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                        (username, password_hash, "user"),
                    )
                    conn.commit()
                    return User(id=cursor.lastrowid or 0, username=username, role="user")
                except sqlite3.IntegrityError:
                    raise ValueError("Username already exists")

    def login(self, username: str, password: str) -> tuple[User, Session]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
                if row is None:
                    raise ValueError("Invalid username or password")

                if not bcrypt.checkpw(password.encode(), row["password_hash"].encode()):
                    raise ValueError("Invalid username or password")

                user = User(id=row["id"], username=row["username"], role=row["role"])
                token = secrets.token_urlsafe(32)
                expires_at = time.time() + 86400  # 24 hours
                conn.execute(
                    "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
                    (token, user.id, expires_at),
                )
                conn.commit()
                session = Session(token=token, user_id=user.id, username=user.username, role=user.role, expires_at=expires_at)
                return user, session

    def validate_session(self, token: str) -> Optional[Session]:
        if not token:
            return None
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT s.token, s.user_id, s.expires_at, u.username, u.role
                    FROM sessions s JOIN users u ON s.user_id = u.id
                    WHERE s.token = ?
                    """,
                    (token,),
                ).fetchone()
                if row is None:
                    return None
                if time.time() > row["expires_at"]:
                    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                    conn.commit()
                    return None
                return Session(
                    token=row["token"],
                    user_id=row["user_id"],
                    username=row["username"],
                    role=row["role"],
                    expires_at=row["expires_at"],
                )

    def logout(self, token: str) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                conn.commit()

    def list_users(self) -> list[User]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute("SELECT id, username, role FROM users ORDER BY id").fetchall()
                return [User(id=r["id"], username=r["username"], role=r["role"]) for r in rows]

    def ensure_admin(self, username: str, password: str) -> User:
        """Create initial admin user if no users exist."""
        with self._lock:
            with self._connect() as conn:
                row = conn.execute("SELECT COUNT(*) as cnt FROM users").fetchone()
                if row and row["cnt"] > 0:
                    raise ValueError("Users already exist")
            return self.register(username, password)

    def count_users(self) -> int:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute("SELECT COUNT(*) as cnt FROM users").fetchone()
                return row["cnt"] if row else 0
