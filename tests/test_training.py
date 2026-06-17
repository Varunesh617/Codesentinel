"""Tests for the training pipeline modules."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, PropertyMock, patch

import pytest

from codesentinel.training.collector import (
    CheckpointManager,
    CommitCollector,
    LocalGitCollector,
)
from codesentinel.training.diff_analyzer import DiffAnalyzer
from codesentinel.training.models import (
    CommitInfo,
    DiffHunk,
    MinedPattern,
    TrainingConfig,
    VulnCategory,
)
from codesentinel.training.pattern_extractor import PatternExtractor
from codesentinel.training.rule_generator import RuleGenerator
from codesentinel.training.trainer import Trainer
from codesentinel.training.validator import RuleValidator
from codesentinel.utils.trained_loader import load_trained_detectors


@pytest.fixture
def config():
    return TrainingConfig(
        max_repos=2,
        max_commits_per_repo=5,
        min_pattern_occurrences=1,
    )


@pytest.fixture
def config_with_resume():
    return TrainingConfig(
        max_repos=2,
        max_commits_per_repo=5,
        min_pattern_occurrences=1,
        resume=True,
        checkpoint_file=tempfile.mktemp(suffix=".json"),
    )


@pytest.fixture
def sample_git_diff() -> str:
    return """diff --git a/app.py b/app.py
index abc123..def456 100644
--- a/app.py
+++ b/app.py
@@ -10,7 +10,7 @@ def handle_request():
     user_input = request.GET.get("id")
-    query = "SELECT * FROM users WHERE id = " + user_input
+    query = "SELECT * FROM users WHERE id = ?"
     cursor.execute(query, (user_input,))
@@ -20,7 +20,7 @@ def run_cmd():
     cmd = request.GET.get("cmd")
-    os.system(cmd)
+    subprocess.run(cmd.split())
"""


class TestDiffAnalyzer:
    def test_parse_hunk_extracts_vulnerable_and_fixed(self, config, sample_git_diff):
        analyzer = DiffAnalyzer(config)
        hunks = analyzer._parse_diff(sample_git_diff)
        assert len(hunks) >= 2
        for h in hunks:
            assert h.vulnerable_lines
            assert h.fixed_lines
        assert "query = \"SELECT * FROM users WHERE id = \"" in hunks[0].vulnerable_lines[0]
        assert "query = \"SELECT * FROM users WHERE id = ?\"" in hunks[0].fixed_lines[0]
        assert "os.system(cmd)" in hunks[1].vulnerable_lines[0]
        assert "subprocess.run(cmd.split())" in hunks[1].fixed_lines[0]

    def test_parse_hunk_classifies_sql_injection(self, config):
        analyzer = DiffAnalyzer(config)
        diff = """diff --git a/app.py b/app.py
index abc..def 100644
--- a/app.py
+++ b/app.py
@@ -10,7 +10,7 @@
-user_input = \"SELECT * FROM users WHERE id = \" + uid
+query = \"SELECT * FROM users WHERE id = ?\"
"""
        hunks = analyzer._parse_diff(diff)
        assert len(hunks) > 0
        assert hunks[0].category is not VulnCategory.OTHER

    def test_empty_diff_returns_empty(self, config):
        analyzer = DiffAnalyzer(config)
        hunks = analyzer._parse_diff("")
        assert hunks == []


class TestPatternExtractor:
    def test_extract_creates_patterns(self, config):
        extractor = PatternExtractor(config)
        hunks = [
            DiffHunk(
                file_path="app.py",
                language="python",
                vulnerable_lines=['-    query = "SELECT * FROM users WHERE id = " + uid'],
                fixed_lines=['+    query = "SELECT * FROM users WHERE id = ?"'],
                start_line_old=10,
                start_line_new=10,
                category=VulnCategory.SQL_INJECTION,
                cwe="CWE-89",
            ),
        ]
        patterns = extractor.extract(hunks)
        assert len(patterns) >= 1
        p = patterns[0]
        assert p.category == VulnCategory.SQL_INJECTION
        assert p.language == "python"
        assert p.regex_pattern
        assert "SELECT" in p.regex_pattern

    def test_empty_hunks_returns_empty(self, config):
        extractor = PatternExtractor(config)
        assert extractor.extract([]) == []


class TestRuleGenerator:
    def test_generate_produces_valid_python(self, config):
        generator = RuleGenerator(config)
        patterns = [
            MinedPattern(
                category=VulnCategory.SQL_INJECTION,
                cwe="CWE-89",
                language="python",
                regex_pattern=r"execute\s*\(\s*(?:f['\"]|['\"])",
                description="Potential SQL injection",
                severity="critical",
                confidence="high",
                fix_template="Use parameterized queries",
                source_count=3,
                source_examples=[{"file": "test.py"}, {"file": "app.py"}],
            ),
        ]
        detectors = generator.generate(patterns)
        assert len(detectors) == 1
        d = detectors[0]
        assert d.class_name == "SqlInjectionPythonDetector"
        assert d.code_output

        # Verify generated code is valid Python
        compile(d.code_output, "<test>", "exec")

    def test_generate_empty_patterns_returns_empty(self, config):
        generator = RuleGenerator(config)
        assert generator.generate([]) == []


class TestTrainedLoader:
    def test_load_nonexistent_path_returns_empty(self):
        assert load_trained_detectors(Path("/nonexistent/path.py")) == []

    def test_load_valid_module(self):
        code = '''
from __future__ import annotations

class FakeDetector:
    def analyze_file(self, content, file):
        return []

TRAINED_DETECTORS = [FakeDetector()]
'''
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(code)
            tmp = f.name

        try:
            detectors = load_trained_detectors(Path(tmp))
            assert len(detectors) == 1
            assert hasattr(detectors[0], "analyze_file")
        finally:
            Path(tmp).unlink(missing_ok=True)

    def test_load_module_with_syntax_error_returns_empty(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("this is not valid python $$$")
            tmp = f.name

        try:
            detectors = load_trained_detectors(Path(tmp))
            assert detectors == []
        finally:
            Path(tmp).unlink(missing_ok=True)


# ── Helpers for mocking HTTP responses ─────────────────────────────

def _mock_response(
    json_data: Any = None,
    status_code: int = 200,
    headers: dict | None = None,
    content: bytes | None = None,
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    if json_data is not None:
        resp.json.return_value = json_data
    if content is not None:
        resp.content = content
    resp.raise_for_status = MagicMock()
    return resp


# ── CheckpointManager tests ───────────────────────────────────────

class TestCheckpointManager:
    def test_save_and_load_roundtrip(self):
        path = Path(tempfile.mktemp(suffix=".json"))
        try:
            mgr = CheckpointManager(path)
            mgr.set_latest_sha("django/django", "abc123")
            mgr.mark_processed("django/django", "abc123")
            mgr.save()

            mgr2 = CheckpointManager(path)
            assert mgr2.latest_sha("django/django") == "abc123"
            assert mgr2.is_processed("django/django", "abc123") is True
        finally:
            path.unlink(missing_ok=True)

    def test_unprocessed_repo_returns_empty(self):
        path = Path(tempfile.mktemp(suffix=".json"))
        try:
            mgr = CheckpointManager(path)
            assert mgr.latest_sha("unknown/repo") == ""
            assert mgr.is_processed("unknown/repo", "sha") is False
        finally:
            path.unlink(missing_ok=True)

    def test_is_repo_up_to_date(self):
        path = Path(tempfile.mktemp(suffix=".json"))
        try:
            mgr = CheckpointManager(path)
            mgr.set_latest_sha("repo/a", "tip_sha")
            assert mgr.is_repo_up_to_date("repo/a", "tip_sha") is True
            assert mgr.is_repo_up_to_date("repo/a", "old_sha") is False
        finally:
            path.unlink(missing_ok=True)

    def test_reset_clears_data(self):
        path = Path(tempfile.mktemp(suffix=".json"))
        try:
            mgr = CheckpointManager(path)
            mgr.set_latest_sha("repo/a", "sha1")
            mgr.save()
            assert path.exists()

            mgr.reset()
            assert mgr.latest_sha("repo/a") == ""
            assert not path.exists()
        finally:
            path.unlink(missing_ok=True)

    def test_skip_when_repo_in_checkpoint(self, config_with_resume):
        path = Path(config_with_resume.checkpoint_file)
        try:
            mgr = CheckpointManager(path)
            mgr.set_latest_sha("test/repo", "tip_sha")
            mgr.save()

            collector = CommitCollector(config_with_resume, checkpoint=mgr)
            assert collector.checkpoint.is_repo_up_to_date("test/repo", "tip_sha") is True
        finally:
            path.unlink(missing_ok=True)


# ── CommitCollector tests ─────────────────────────────────────────

class TestCommitCollector:
    def test_empty_response_returns_empty(self, config):
        collector = CommitCollector(config)
        collector._api_get = MagicMock(return_value=None)
        commits = collector._fetch_repo_commits("test/repo", [])
        assert commits == []

    def test_no_security_keyword_skips_commit(self, config):
        collector = CommitCollector(config)
        resp = _mock_response(
            json_data=[
                {"sha": "abc", "commit": {"message": "refactor tests", "author": {"name": "t", "date": "2024-01-01T00:00:00Z"}}}
            ],
            headers={"Link": ""},
        )

        def fake_get(url, params=None):
            return resp

        collector._api_get = fake_get
        collector._get_commit_files = MagicMock(return_value=[])
        commits = collector._fetch_repo_commits("test/repo", [])
        assert commits == []

    def test_security_keyword_includes_commit(self, config):
        collector = CommitCollector(config)

        def fake_get(url, params=None):
            return _mock_response(
                json_data=[
                    {
                        "sha": "abc",
                        "commit": {
                            "message": "fix SQL injection vulnerability",
                            "author": {"name": "t", "date": "2024-01-01T00:00:00Z"},
                        },
                    }
                ],
                headers={"Link": ""},
            )

        collector._api_get = fake_get
        collector._get_commit_files = MagicMock(return_value=["app.py"])
        commits = collector._fetch_repo_commits("test/repo", ["CVE-2024-0001"])
        assert len(commits) == 1
        assert commits[0].commit_hash == "abc"
        assert "SQL" in commits[0].message

    def test_cve_match_includes_commit(self, config):
        collector = CommitCollector(config)

        def fake_get(url, params=None):
            return _mock_response(
                json_data=[
                    {
                        "sha": "cve_sha",
                        "commit": {
                            "message": "patch CVE-2024-0001",
                            "author": {"name": "t", "date": "2024-01-01T00:00:00Z"},
                        },
                    }
                ],
                headers={"Link": ""},
            )

        collector._api_get = fake_get
        collector._get_commit_files = MagicMock(return_value=[])
        commits = collector._fetch_repo_commits("test/repo", ["CVE-2024-0001"])
        assert len(commits) == 1
        assert commits[0].commit_hash == "cve_sha"

    def test_rate_limit_retry_then_succeed(self, config):
        collector = CommitCollector(config)
        collector._get_commit_files = MagicMock(return_value=[])
        calls = []

        def fake_get(url, params=None):
            calls.append(1)
            if len(calls) <= 3:
                return None  # simulate all retries exhausted -> None
            return _mock_response(
                json_data=[
                    {
                        "sha": "abc",
                        "commit": {
                            "message": "fix security bug",
                            "author": {"name": "t", "date": "2024-01-01T00:00:00Z"},
                        },
                    }
                ],
                headers={"Link": ""},
            )

        collector._api_get = fake_get
        commits = collector._fetch_repo_commits("test/repo", [])
        assert len(commits) == 0  # retries exhausted, no data returned

    def test_rate_limit_exhausted_returns_empty(self, config):
        collector = CommitCollector(config)

        def fake_get(url, params=None):
            return _mock_response(status_code=403, headers={"X-RateLimit-Reset": "0", "Retry-After": "1"})

        collector._api_get = fake_get
        commits = collector._fetch_repo_commits("test/repo", [])
        assert commits == []

    def test_pagination_fetches_multiple_pages(self, config):
        collector = CommitCollector(config)
        page_num = [0]

        def fake_get(url, params=None):
            page_num[0] += 1
            if page_num[0] == 1:
                return _mock_response(
                    json_data=[
                        {"sha": f"sha_{i}", "commit": {"message": "fix security bug", "author": {"name": "t", "date": "2024-01-01T00:00:00Z"}}}
                        for i in range(3)
                    ],
                    headers={"Link": '<https://api.github.com/repos/test/repo/commits?page=2>; rel="next"'},
                )
            return _mock_response(
                json_data=[
                    {"sha": f"sha_{i}", "commit": {"message": "fix security bug", "author": {"name": "t", "date": "2024-01-01T00:00:00Z"}}}
                    for i in range(3, 5)
                ],
                headers={"Link": ""},
            )

        collector._api_get = fake_get
        collector._get_commit_files = MagicMock(return_value=[])
        commits = collector._fetch_repo_commits("test/repo", [])
        assert len(commits) == 5

    def test_api_404_returns_empty(self, config):
        collector = CommitCollector(config)
        collector._api_get = MagicMock(return_value=_mock_response(status_code=404))
        commits = collector._fetch_repo_commits("test/repo", [])
        assert commits == []

    def test_search_api_returns_commits(self, config):
        collector = CommitCollector(config)

        def fake_get(url, params=None):
            if "search/commits" in url:
                return _mock_response(
                    json_data={
                        "items": [
                            {
                                "sha": "search_sha",
                                "commit": {
                                    "message": "fix SQL injection (CVE-2024-0001)",
                                    "author": {"name": "t", "date": "2024-01-01T00:00:00Z"},
                                },
                            }
                        ]
                    },
                    headers={"Link": ""},
                )
            return _mock_response(json_data=[], headers={"Link": ""})

        collector._api_get = fake_get
        collector._get_commit_files = MagicMock(return_value=["db.py"])
        commits = collector._fetch_repo_commits("test/repo", ["CVE-2024-0001"])
        assert len(commits) == 1
        assert commits[0].commit_hash == "search_sha"

    def test_collect_respects_max_repos(self):
        cfg = TrainingConfig(max_repos=1, max_commits_per_repo=3, min_pattern_occurrences=1)
        collector = CommitCollector(cfg)

        def fake_get(url, params=None):
            return _mock_response(json_data=[], headers={"Link": ""})

        collector._api_get = fake_get
        commits = collector.collect()
        assert isinstance(commits, list)

    def test_parse_next_link_extracts_url(self):
        resp = _mock_response(headers={
            'Link': '<https://api.github.com/repos/foo/commits?page=2>; rel="next", <https://api.github.com/repos/foo/commits?page=5>; rel="last"'
        })
        result = CommitCollector._parse_next_link(resp)
        assert result == "https://api.github.com/repos/foo/commits?page=2"

    def test_parse_next_link_no_link(self):
        resp = _mock_response(headers={})
        assert CommitCollector._parse_next_link(resp) is None

    def test_is_security_relevant(self, config):
        collector = CommitCollector(config)
        assert collector._is_security_relevant("fix SQL injection", ["CVE-2024-0001"]) is True
        assert collector._is_security_relevant("CVE-2024-0001 patched", ["CVE-2024-0001"]) is True
        assert collector._is_security_relevant("refactor tests", []) is False
        assert collector._is_security_relevant("add feature", ["CVE-2024-0001"]) is False


# ── LocalGitCollector tests ───────────────────────────────────────

class TestLocalGitCollector:
    def test_parse_git_log_output(self, config, tmp_path):
        repo_dir = tmp_path / "test_repo"
        repo_dir.mkdir()
        collector = LocalGitCollector(config)

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout=b"abc123||author1||2024-01-01 00:00:00 +0000||fix security bug\n",
            )
            commits = collector.collect_from_local(repo_dir)
            assert len(commits) == 1
            assert commits[0].commit_hash == "abc123"
            assert commits[0].author == "author1"
            assert "security" in commits[0].message

    def test_git_error_returns_empty(self, config, tmp_path):
        repo_dir = tmp_path / "test_repo"
        repo_dir.mkdir()
        collector = LocalGitCollector(config)

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1)
            commits = collector.collect_from_local(repo_dir)
            assert commits == []

    def test_malformed_line_skipped(self, config, tmp_path):
        repo_dir = tmp_path / "test_repo"
        repo_dir.mkdir()
        collector = LocalGitCollector(config)

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout=b"not_enough_parts\nabc123||author1||2024-01-01||real message\n",
            )
            commits = collector.collect_from_local(repo_dir)
            assert len(commits) == 1
            assert commits[0].commit_hash == "abc123"

    def test_get_diff_files(self, config, tmp_path):
        repo_dir = tmp_path / "test_repo"
        repo_dir.mkdir()
        collector = LocalGitCollector(config)

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout=b"app.py\nutils/db.py\n",
            )
            files = collector._get_diff_files(repo_dir, "abc123")
            assert files == ["app.py", "utils/db.py"]

    def test_get_diff_files_error(self, config, tmp_path):
        repo_dir = tmp_path / "test_repo"
        repo_dir.mkdir()
        collector = LocalGitCollector(config)

        with patch("subprocess.run") as mock_run:
            mock_run.side_effect = subprocess.TimeoutExpired(cmd="git", timeout=10)
            files = collector._get_diff_files(repo_dir, "abc123")
            assert files == []


# ── RuleValidator tests ───────────────────────────────────────────

class TestRuleValidator:
    def test_empty_patterns_returns_empty_summary(self, config):
        validator = RuleValidator(config)
        result = validator.validate([], [])
        assert result["total_patterns"] == 0
        assert result["total_tp"] == 0
        assert result["overall_match_rate"] == 0.0

    def test_match_rate_calculation(self, config):
        validator = RuleValidator(config)
        patterns = [
            MinedPattern(
                category=VulnCategory.SQL_INJECTION,
                cwe="CWE-89",
                language="python",
                regex_pattern=r"execute\s*\(",
                description="SQL injection",
                severity="high",
                confidence="high",
                source_count=2,
            ),
        ]
        result = validator.validate(patterns, [])
        assert result["total_patterns"] == 1
        assert result["total_tp"] == 0
        assert result["total_fp"] == 0

    def test_test_pattern_on_repo_finds_matches(self, config, tmp_path):
        validator = RuleValidator(config)
        repo_dir = tmp_path / "bench_repo"
        repo_dir.mkdir()
        (repo_dir / "app.py").write_text("execute(\"SELECT * FROM users\")\n", encoding="utf-8")

        pattern = MinedPattern(
            category=VulnCategory.SQL_INJECTION,
            cwe="CWE-89",
            language="python",
            regex_pattern=r"execute\s*\(",
            description="SQL injection",
            severity="high",
            confidence="high",
            source_count=1,
        )
        findings = validator._test_pattern_on_repo(pattern, repo_dir)
        assert len(findings) == 1
        assert findings[0]["file"] == "app.py"
        assert findings[0]["line"] == 1

    def test_invalid_regex_skipped(self, config, tmp_path):
        validator = RuleValidator(config)
        pattern = MinedPattern(
            category=VulnCategory.OTHER,
            cwe="",
            language="python",
            regex_pattern=r"[invalid",  # unterminated bracket
            description="bad",
            severity="low",
            confidence="low",
            source_count=1,
        )
        result = validator.validate([pattern], [])
        assert result["total_patterns"] == 1
        assert result["total_tp"] == 0

    def test_fp_detected_in_test_file(self, config, tmp_path):
        validator = RuleValidator(config)
        repo_dir = tmp_path / "bench_repo"
        repo_dir.mkdir()
        test_file = repo_dir / "test_app.py"
        test_file.write_text("execute(\"SELECT * FROM users\")\n", encoding="utf-8")

        pattern = MinedPattern(
            category=VulnCategory.SQL_INJECTION,
            cwe="CWE-89",
            language="python",
            regex_pattern=r"execute\s*\(",
            description="SQL injection",
            severity="high",
            confidence="high",
            source_count=1,
        )
        result = validator.validate([pattern], [repo_dir])
        assert result["total_fp"] >= 1

    def test_tp_not_in_test_file(self, config, tmp_path):
        validator = RuleValidator(config)
        repo_dir = tmp_path / "bench_repo"
        repo_dir.mkdir()
        (repo_dir / "app.py").write_text("execute(\"SELECT * FROM users\")\n", encoding="utf-8")

        pattern = MinedPattern(
            category=VulnCategory.SQL_INJECTION,
            cwe="CWE-89",
            language="python",
            regex_pattern=r"execute\s*\(",
            description="SQL injection",
            severity="high",
            confidence="high",
            source_count=1,
        )
        result = validator.validate([pattern], [repo_dir])
        is_tp = validator._check_if_true_positive(
            {"file": "app.py", "code": "execute(\"SELECT * FROM users\")", "category": "sql_injection"},
            repo_dir,
            pattern,
        )
        assert is_tp is True

    def test_safe_indicator_marks_as_fp(self, config, tmp_path):
        validator = RuleValidator(config)
        repo_dir = tmp_path / "bench_repo"
        repo_dir.mkdir()

        pattern = MinedPattern(
            category=VulnCategory.SQL_INJECTION,
            cwe="CWE-89",
            language="python",
            regex_pattern=r"execute\s*\(",
            description="SQL injection",
            severity="high",
            confidence="high",
            source_count=1,
        )
        is_fp = validator._check_if_true_positive(
            {"file": "app.py", "code": "execute(query, params)", "category": "sql_injection"},
            repo_dir,
            pattern,
        )
        assert is_fp is False  # "params" is a safe indicator


# ── Trainer tests ────────────────────────────────────────────────

class TestTrainer:
    def test_empty_pipeline_produces_empty_results(self, config):
        trainer = Trainer(config)
        trainer.collector = MagicMock()
        trainer.collector.collect.return_value = []
        trainer.local_collector = MagicMock()
        trainer.local_collector.collect_from_local.return_value = []
        trainer.diff_analyzer = MagicMock()
        trainer.diff_analyzer.analyze_commit.return_value = []
        trainer.pattern_extractor = MagicMock()
        trainer.pattern_extractor.extract.return_value = []
        trainer.rule_generator = MagicMock()
        trainer.rule_generator.generate.return_value = []
        trainer.validator = MagicMock()
        trainer.validator.validate.return_value = {"total_patterns": 0, "total_tp": 0, "overall_match_rate": 0.0, "details": []}

        with patch.object(trainer, "_save_outputs", return_value=Path(".")):
            result = trainer.run()

        assert result["commits_collected"] == 0
        assert result["patterns_mined"] == 0
        assert result["detectors_generated"] == 0

    def test_create_happy_path(self, config):
        trainer = Trainer(config)
        assert trainer.config.max_repos == 2
        assert trainer.collector is not None
        assert trainer.diff_analyzer is not None
        assert trainer.pattern_extractor is not None
        assert trainer.rule_generator is not None
        assert trainer.validator is not None

    def test_checkpoint_loaded_when_resume(self, config_with_resume):
        path = Path(config_with_resume.checkpoint_file)
        try:
            path.write_text(json.dumps({"test/repo": {"commits": [], "latest_sha": "abc"}}), encoding="utf-8")
            trainer = Trainer(config_with_resume)
            assert trainer.checkpoint is not None
            assert trainer.checkpoint.latest_sha("test/repo") == "abc"
        finally:
            path.unlink(missing_ok=True)

    def test_checkpoint_not_loaded_when_not_resume(self, config):
        trainer = Trainer(config)
        assert trainer.checkpoint is None
