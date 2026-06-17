import tempfile
from pathlib import Path

import pytest

from codesentinel.scanners.discovery import RepoDiscovery
from codesentinel.scanners.walker import FileWalker


class TestRepoDiscovery:
    def test_scan_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            discovery = RepoDiscovery(Path(tmpdir))
            files = discovery.scan()
            assert len(files) == 0

    def test_scan_python_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            test_file = Path(tmpdir) / "test.py"
            test_file.write_text("x = 1\n")
            discovery = RepoDiscovery(Path(tmpdir))
            files = discovery.scan()
            assert len(files) == 1
            assert files[0].language == "python"
            assert files[0].extension == ".py"

    def test_detect_languages(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "test.py").write_text("")
            (Path(tmpdir) / "test.js").write_text("")
            (Path(tmpdir) / "test.ts").write_text("")
            discovery = RepoDiscovery(Path(tmpdir))
            discovery.scan()
            langs = discovery.detect_languages()
            assert langs.get("python") == 1
            assert langs.get("javascript") == 1
            assert langs.get("typescript") == 1

    def test_detect_frameworks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "package.json").write_text("{}")
            (Path(tmpdir) / "pyproject.toml").write_text("")
            discovery = RepoDiscovery(Path(tmpdir))
            discovery.scan()
            frameworks = discovery.detect_frameworks()
            assert "node" in frameworks
            assert "python" in frameworks

    def test_respects_gitignore(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / ".gitignore").write_text("ignored_file.py\n")
            (Path(tmpdir) / "ignored_file.py").write_text("x = 1")
            (Path(tmpdir) / "kept_file.py").write_text("y = 2")
            discovery = RepoDiscovery(Path(tmpdir))
            files = discovery.scan()
            rel_paths = [f.rel_path for f in files]
            assert "kept_file.py" in rel_paths

    def test_excludes_node_modules(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            node_mod = Path(tmpdir) / "node_modules"
            node_mod.mkdir()
            (node_mod / "express").mkdir()
            (node_mod / "express" / "index.js").write_text("module.exports = {}")
            (Path(tmpdir) / "index.js").write_text("const x = 1")
            discovery = RepoDiscovery(Path(tmpdir))
            files = discovery.scan()
            assert len(files) == 1


class TestFileWalker:
    def test_walker_filters(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "a.py").write_text("")
            (Path(tmpdir) / "b.js").write_text("")
            discovery = RepoDiscovery(Path(tmpdir))
            walker = FileWalker(discovery)
            walker.walk()
            py_files = list(walker.by_language("python"))
            assert len(py_files) == 1
            js_files = list(walker.by_language("javascript"))
            assert len(js_files) == 1
