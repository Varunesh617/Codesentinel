import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from codesentinel.scanners.git_diff import get_changed_files, get_changed_lines, is_git_repo


@pytest.fixture
def git_repo():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["git", "init"], cwd=tmp, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@test.com"], cwd=tmp, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp, capture_output=True)
        yield Path(tmp)


class TestGitDiff:
    def test_is_git_repo_true(self, git_repo):
        assert is_git_repo(git_repo) is True

    def test_is_git_repo_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            assert is_git_repo(Path(tmp)) is False

    def test_get_changed_files_empty_repo(self, git_repo):
        result = get_changed_files(git_repo)
        assert isinstance(result, list)

    def test_get_changed_files_with_staged_changes(self, git_repo):
        base_file = git_repo / "base.py"
        base_file.write_text("base\n")
        subprocess.run(["git", "add", "."], cwd=git_repo, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=git_repo, capture_output=True)

        test_file = git_repo / "test.py"
        test_file.write_text("x = 1\n")
        subprocess.run(["git", "add", "."], cwd=git_repo, capture_output=True)
        result = get_changed_files(git_repo)
        assert "test.py" in result

    def test_get_changed_files_after_commit(self, git_repo):
        test_file = git_repo / "test.py"
        test_file.write_text("x = 1\n")
        subprocess.run(["git", "add", "."], cwd=git_repo, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=git_repo, capture_output=True)

        test_file.write_text("x = 2\n")
        result = get_changed_files(git_repo)
        assert "test.py" in result

    def test_get_changed_lines(self, git_repo):
        test_file = git_repo / "test.py"
        test_file.write_text("line1\nline2\nline3\n")
        subprocess.run(["git", "add", "."], cwd=git_repo, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=git_repo, capture_output=True)

        test_file.write_text("line1\nmodified\nline3\n")
        result = get_changed_lines(git_repo, "test.py")
        assert 2 in result

    def test_get_changed_lines_no_changes(self, git_repo):
        test_file = git_repo / "test.py"
        test_file.write_text("line1\nline2\n")
        subprocess.run(["git", "add", "."], cwd=git_repo, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=git_repo, capture_output=True)

        result = get_changed_lines(git_repo, "test.py")
        assert result == set()

    def test_get_changed_lines_new_file(self, git_repo):
        test_file = git_repo / "new.py"
        test_file.write_text("a\nb\nc\n")
        result = get_changed_lines(git_repo, "new.py")
        assert isinstance(result, set)

    def test_get_changed_files_from_branch_ref(self, git_repo):
        test_file = git_repo / "master.py"
        test_file.write_text("x = 1\n")
        subprocess.run(["git", "add", "."], cwd=git_repo, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=git_repo, capture_output=True)

        result = get_changed_files(git_repo, branch="HEAD")
        assert isinstance(result, list)
