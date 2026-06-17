"""Tests for the repo discovery and file scanning module."""

from __future__ import annotations

from pathlib import Path

import pytest

from codesentinel.scanners.discovery import LANGUAGE_MAP, SPECIAL_FILES, FileInfo, RepoDiscovery


class TestFileInfo:
    def test_is_binary_detects_null_bytes(self, tmp_path):
        f = tmp_path / "test.bin"
        f.write_bytes(b"hello\x00world")
        fi = FileInfo(path=f, rel_path="test.bin", extension=".bin", size=11, language="unknown")
        assert fi.is_binary is True

    def test_is_binary_text_file(self, tmp_path):
        f = tmp_path / "test.txt"
        f.write_text("hello world")
        fi = FileInfo(path=f, rel_path="test.txt", extension=".txt", size=11, language="unknown")
        assert fi.is_binary is False

    def test_is_binary_caches(self, tmp_path):
        f = tmp_path / "test.bin"
        f.write_bytes(b"\x00")
        fi = FileInfo(path=f, rel_path="test.bin", extension=".bin", size=1, language="unknown")
        assert fi.is_binary is True
        assert fi._is_binary_cache is True

    def test_is_binary_missing_file(self, tmp_path):
        f = tmp_path / "missing.bin"
        fi = FileInfo(path=f, rel_path="missing.bin", extension=".bin", size=0, language="unknown")
        assert fi.is_binary is True


class TestLanguageMap:
    def test_python_extensions(self):
        for ext in (".py", ".pyw"):
            assert LANGUAGE_MAP[ext] == "python"

    def test_javascript_extensions(self):
        for ext in (".js", ".jsx", ".mjs"):
            assert LANGUAGE_MAP[ext] == "javascript"

    def test_unknown_extension(self):
        assert LANGUAGE_MAP.get(".xyz", "unknown") == "unknown"

    def test_special_files(self):
        assert SPECIAL_FILES["Dockerfile"] == "docker"
        assert SPECIAL_FILES["Makefile"] == "make"
        assert SPECIAL_FILES["Cargo.toml"] == "rust"
        assert SPECIAL_FILES["go.mod"] == "go"


class TestRepoDiscovery:
    def test_scan_finds_python_files(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "main.py").write_text("print('hello')\n")
        (src / "utils.py").write_text("def foo(): pass\n")

        discovery = RepoDiscovery(tmp_path)
        files = discovery.scan()
        assert len(files) == 2
        assert all(f.language == "python" for f in files)

    def test_scan_skips_node_modules(self, tmp_path):
        nm = tmp_path / "node_modules"
        nm.mkdir()
        (nm / "bad.py").write_text("evil")
        src = tmp_path / "src"
        src.mkdir()
        (src / "good.py").write_text("good")

        discovery = RepoDiscovery(tmp_path)
        files = discovery.scan()
        assert all("node_modules" not in f.rel_path for f in files)
        assert len(files) == 1

    def test_scan_skips_gitignore_matches(self, tmp_path):
        (tmp_path / ".gitignore").write_text("*.pyc\n__pycache__/\n")
        (tmp_path / "main.py").write_text("ok")
        (tmp_path / "main.pyc").write_text("ignored")

        discovery = RepoDiscovery(tmp_path)
        files = discovery.scan()
        paths = [f.rel_path for f in files]
        assert "main.py" in paths
        assert "main.pyc" not in paths

    def test_scan_counts_binary_included_but_no_lines(self, tmp_path):
        f = tmp_path / "data.bin"
        f.write_bytes(b"\x00\x01\x02")
        (tmp_path / "text.py").write_text("ok\nline2\n")

        discovery = RepoDiscovery(tmp_path)
        files = discovery.scan()
        assert len(files) == 2
        bin_file = next(fi for fi in files if fi.extension == ".bin")
        assert bin_file.lines == 0
        py_file = next(fi for fi in files if fi.language == "python")
        assert py_file.lines == 2

    def test_scan_skips_files_over_1mb(self, tmp_path):
        f = tmp_path / "huge.py"
        with f.open("wb") as fh:
            fh.seek(2_000_000)
            fh.write(b"\n")
        (tmp_path / "small.py").write_text("ok")

        discovery = RepoDiscovery(tmp_path)
        files = discovery.scan()
        assert len(files) == 1
        assert files[0].rel_path == "small.py"

    def test_scan_respects_exclude_patterns(self, tmp_path):
        (tmp_path / "main.py").write_text("ok")
        (tmp_path / "test_main.py").write_text("test")
        (tmp_path / "vendor").mkdir()
        (tmp_path / "vendor" / "lib.py").write_text("lib")

        discovery = RepoDiscovery(tmp_path, exclude=["test_*", "vendor/*"])
        files = discovery.scan()
        paths = [f.rel_path for f in files]
        assert "main.py" in paths
        assert "test_main.py" not in paths
        assert "vendor/lib.py" not in paths

    def test_scan_empty_directory(self, tmp_path):
        discovery = RepoDiscovery(tmp_path)
        files = discovery.scan()
        assert files == []

    def test_detect_languages(self, tmp_path):
        (tmp_path / "main.py").write_text("py")
        (tmp_path / "app.js").write_text("js")
        (tmp_path / "styles.css").write_text("css")

        discovery = RepoDiscovery(tmp_path)
        discovery.scan()
        langs = discovery.detect_languages()
        assert langs["python"] == 1
        assert langs["javascript"] == 1
        assert langs["css"] == 1

    def test_detect_languages_no_files(self, tmp_path):
        discovery = RepoDiscovery(tmp_path)
        discovery.scan()
        assert discovery.detect_languages() == {}

    def test_detect_frameworks_node(self, tmp_path):
        (tmp_path / "package.json").write_text("{}")
        (tmp_path / "main.js").write_text("js")

        discovery = RepoDiscovery(tmp_path)
        discovery.scan()
        frameworks = discovery.detect_frameworks()
        assert "node" in frameworks

    def test_detect_frameworks_python(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text("")
        discovery = RepoDiscovery(tmp_path)
        discovery.scan()
        assert "python" in discovery.detect_frameworks()

    def test_detect_frameworks_rust(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text("")
        discovery = RepoDiscovery(tmp_path)
        discovery.scan()
        assert "rust" in discovery.detect_frameworks()

    def test_detect_frameworks_go(self, tmp_path):
        (tmp_path / "go.mod").write_text("")
        discovery = RepoDiscovery(tmp_path)
        discovery.scan()
        assert "go" in discovery.detect_frameworks()

    def test_detect_frameworks_none(self, tmp_path):
        discovery = RepoDiscovery(tmp_path)
        discovery.scan()
        assert discovery.detect_frameworks() == []

    def test_scan_skips_hidden_dirs_by_default(self, tmp_path):
        hidden = tmp_path / ".hidden"
        hidden.mkdir()
        (hidden / "secret.py").write_text("secret")

        (tmp_path / "visible.py").write_text("visible")
        discovery = RepoDiscovery(tmp_path)
        files = discovery.scan()
        assert len(files) == 1
        assert files[0].rel_path == "visible.py"

    def test_scan_special_file_detection(self, tmp_path):
        (tmp_path / "Dockerfile").write_text("FROM python")
        (tmp_path / "Makefile").write_text("all:")
        discovery = RepoDiscovery(tmp_path)
        files = discovery.scan()
        langs = {f.rel_path: f.language for f in files}
        assert langs.get("Dockerfile") == "docker"
        assert langs.get("Makefile") == "make"
