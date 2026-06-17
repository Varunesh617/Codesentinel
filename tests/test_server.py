from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Generator

import pytest
from fastapi.testclient import TestClient

from codesentinel.models.finding import Finding, Severity, Confidence, Category
from codesentinel.models.report import Report, ReportSummary, SeverityDistribution
from codesentinel.server.auth import AuthDB
from codesentinel.server.history import ScanHistory
from codesentinel.server.tasks import TaskManager


# ─── Task Manager Tests ──────────────────────────────────────────────────────


class TestTaskManager:
    def test_create_task(self, tmp_path: Path) -> None:
        tm = TaskManager()
        task_id = tm.create_task()
        assert task_id
        assert len(task_id) == 12

    def test_create_task_with_flags(self, tmp_path: Path) -> None:
        tm = TaskManager()
        task_id = tm.create_task(debug=True, use_osv=True)
        task = tm.get_task(task_id)
        assert task is not None
        assert task.debug is True
        assert task.use_osv is True

    def test_get_unknown_task_returns_none(self, tmp_path: Path) -> None:
        tm = TaskManager()
        assert tm.get_task("nonexistent") is None

    def test_latest_completed_none_when_empty(self, tmp_path: Path) -> None:
        tm = TaskManager()
        assert tm.latest_completed() is None

    def test_latest_completed_returns_most_recent(self, tmp_path: Path) -> None:
        tm = TaskManager()
        t1 = tm.create_task()
        time.sleep(0.01)
        t2 = tm.create_task()

        task1 = tm.get_task(t1)
        task2 = tm.get_task(t2)
        assert task1 is not None
        assert task2 is not None
        task1.status = "completed"
        task2.status = "completed"

        latest = tm.latest_completed()
        assert latest is not None
        assert latest.task_id == t2

    def test_prune_old_tasks(self, tmp_path: Path) -> None:
        tm = TaskManager()
        task_id = tm.create_task()
        task = tm.get_task(task_id)
        assert task is not None
        task.status = "completed"
        task.created_at = time.time() - 7200  # 2 hours old
        tm._prune_locked()
        assert tm.get_task(task_id) is None


# ─── Scan History Tests ──────────────────────────────────────────────────────


def _make_report(scan_id: str = "test-scan") -> Report:
    return Report(
        summary=ReportSummary(
            scan_id=scan_id,
            timestamp="2026-01-01T00:00:00",
            duration_ms=100,
            files_scanned=5,
            dirs_scanned=2,
            total_findings=3,
            severity_distribution=SeverityDistribution(critical=1, high=0, medium=1, low=1, informational=0),
            languages={"python": 5},
            frameworks=["fastapi"],
        ),
        findings=[
            Finding(
                title="Test Finding",
                file="test.py",
                line=10,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                category=Category.SECURITY,
                description="Test description",
                evidence="bad code",
                fix="good code",
            )
        ],
    )


class TestScanHistory:
    def test_save_and_list(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_history.db"
        hist = ScanHistory(db_path)
        report = _make_report("scan-1")
        hist.save_scan(report)

        scans = hist.list_scans()
        assert len(scans) == 1
        assert scans[0]["scan_id"] == "scan-1"

    def test_list_with_limit_and_offset(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_history.db"
        hist = ScanHistory(db_path)
        for i in range(5):
            hist.save_scan(_make_report(f"scan-{i}"))

        scans = hist.list_scans(limit=2, offset=1)
        assert len(scans) == 2

    def test_get_scan_by_id(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_history.db"
        hist = ScanHistory(db_path)
        hist.save_scan(_make_report("find-me"))
        data = hist.get_scan("find-me")
        assert data is not None
        assert data["scan_id"] == "find-me"

    def test_get_scan_not_found(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_history.db"
        hist = ScanHistory(db_path)
        assert hist.get_scan("missing") is None

    def test_get_report(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_history.db"
        hist = ScanHistory(db_path)
        hist.save_scan(_make_report("r1"))
        report = hist.get_report("r1")
        assert report is not None
        assert report.summary.scan_id == "r1"
        assert len(report.findings) == 1

    def test_count(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_history.db"
        hist = ScanHistory(db_path)
        assert hist.count() == 0
        hist.save_scan(_make_report("s1"))
        hist.save_scan(_make_report("s2"))
        assert hist.count() == 2


# ─── Auth Tests ──────────────────────────────────────────────────────────────


class TestAuthDB:
    def test_register_and_login(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        user = auth.register("testuser", "password123")
        assert user.username == "testuser"
        assert user.role == "user"

        user2, session = auth.login("testuser", "password123")
        assert user2.username == "testuser"
        assert session.token
        assert len(session.token) > 20

    def test_login_invalid_password(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        auth.register("user1", "correctpw")
        with pytest.raises(ValueError, match="Invalid username or password"):
            auth.login("user1", "wrongpw")

    def test_login_unknown_user(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        with pytest.raises(ValueError, match="Invalid username or password"):
            auth.login("nobody", "password")

    def test_register_duplicate_username(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        auth.register("dupuser", "password123")
        with pytest.raises(ValueError, match="Username already exists"):
            auth.register("dupuser", "otherpw")

    def test_register_short_username(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        with pytest.raises(ValueError, match="Username must be at least 2 characters"):
            auth.register("x", "password123")

    def test_register_short_password(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        with pytest.raises(ValueError, match="Password must be at least 6 characters"):
            auth.register("validuser", "12345")

    def test_validate_session_valid(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        auth.register("user", "password123")
        _, session = auth.login("user", "password123")
        validated = auth.validate_session(session.token)
        assert validated is not None
        assert validated.username == "user"

    def test_validate_session_expired(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        auth.register("user", "password123")
        _, session = auth.login("user", "password123")
        session.expires_at = time.time() - 100
        with auth._lock:
            with auth._connect() as conn:
                conn.execute("UPDATE sessions SET expires_at = ? WHERE token = ?", (session.expires_at, session.token))
                conn.commit()
        assert auth.validate_session(session.token) is None

    def test_validate_session_none_token(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        assert auth.validate_session("") is None
        assert auth.validate_session(None) is None  # type: ignore

    def test_logout(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        auth.register("user", "password123")
        _, session = auth.login("user", "password123")
        auth.logout(session.token)
        assert auth.validate_session(session.token) is None

    def test_ensure_admin_first_user(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        user = auth.ensure_admin("admin", "adminpass")
        assert user.username == "admin"

    def test_ensure_admin_raises_if_users_exist(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        auth.register("existing", "password123")
        with pytest.raises(ValueError, match="Users already exist"):
            auth.ensure_admin("admin", "adminpass")

    def test_list_users(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        auth.register("alice", "password123")
        auth.register("bob", "password456")
        users = auth.list_users()
        assert len(users) == 2
        assert users[0].username == "alice"
        assert users[1].username == "bob"

    def test_count_users(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_auth.db"
        auth = AuthDB(db_path)
        assert auth.count_users() == 0
        auth.register("u1", "password123")
        assert auth.count_users() == 1


# ─── Server Integration Tests ────────────────────────────────────────────────


_shared_tmp: Path | None = None


@pytest.fixture(scope="class")
def client(tmp_path_factory: pytest.TempPathFactory) -> Generator[TestClient, None, None]:
    """Create a TestClient with the server app, running in a shared temp directory."""
    global _shared_tmp
    shared = tmp_path_factory.mktemp("codesentinel_server_test")
    _shared_tmp = shared
    old_cwd = Path.cwd()
    os.chdir(shared)
    # Clear import cache to force fresh config load
    for mod in list(sys.modules.keys()):
        if "codesentinel" in mod:
            del sys.modules[mod]
    try:
        from codesentinel.server.app import app

        with TestClient(app) as c:
            yield c
    finally:
        os.chdir(old_cwd)


class TestServerAPI:
    def test_dashboard_returns_html(self, client: TestClient) -> None:
        resp = client.get("/")
        assert resp.status_code == 200
        assert "CodeSentinel Dashboard" in resp.text

    def test_report_no_data(self, client: TestClient) -> None:
        resp = client.get("/api/report")
        assert resp.status_code == 404

    def test_scans_list_empty(self, client: TestClient) -> None:
        resp = client.get("/api/scans")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 0

    def test_auth_me_unauthenticated(self, client: TestClient) -> None:
        resp = client.get("/api/auth/me")
        assert resp.status_code == 200
        data = resp.json()
        assert data["authenticated"] is False

    def test_register_and_login_flow(self, client: TestClient) -> None:
        os.environ["CODESENTINEL_ALLOW_REGISTRATION"] = "true"
        try:
            resp = client.post("/api/auth/register", json={"username": "testuser", "password": "password123"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["success"] is True
            assert data["username"] == "testuser"

            resp = client.post("/api/auth/login", json={"username": "testuser", "password": "password123"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["success"] is True
            assert "token" in data
            assert data["username"] == "testuser"
        finally:
            os.environ.pop("CODESENTINEL_ALLOW_REGISTRATION", None)

    def test_auth_register_disabled_by_default(self, client: TestClient) -> None:
        resp = client.post("/api/auth/register", json={"username": "nobody", "password": "password123"})
        assert resp.status_code == 403

    def test_login_invalid_credentials(self, client: TestClient) -> None:
        resp = client.post("/api/auth/login", json={"username": "ghost", "password": "wrong"})
        assert resp.status_code == 401

    def test_webhook_github(self, client: TestClient) -> None:
        resp = client.post(
            "/api/webhook/github",
            json={"ref": "refs/heads/main", "repository": {"full_name": "test/repo"}},
            headers={"content-type": "application/json"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "started"
        assert "task_id" in data

    def test_webhook_gitlab(self, client: TestClient) -> None:
        resp = client.post(
            "/api/webhook/gitlab",
            json={"ref": "refs/heads/main", "project": {"path_with_namespace": "test/repo"}},
            headers={"content-type": "application/json", "x-gitlab-event": "Push Hook"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "started"
        assert "task_id" in data

    def test_webhook_github_signature_validation(self, client: TestClient) -> None:
        os.environ["GITHUB_WEBHOOK_SECRET"] = "mysecret"
        try:
            resp = client.post(
                "/api/webhook/github",
                json={"ref": "refs/heads/main"},
                headers={"content-type": "application/json", "x-hub-signature-256": "sha256=invalid"},
            )
            assert resp.status_code == 401
        finally:
            os.environ.pop("GITHUB_WEBHOOK_SECRET", None)

    def test_health_no_cooldown_on_queries(self, client: TestClient) -> None:
        for _ in range(5):
            resp = client.get("/")
            assert resp.status_code == 200

    def test_invalid_task_status(self, client: TestClient) -> None:
        resp = client.get("/api/scan/status", params={"task_id": "invalid-task"})
        assert resp.status_code == 404
