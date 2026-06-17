import tempfile
from pathlib import Path

import pytest

from codesentinel.models.config import ScanConfig
from codesentinel.scanners.scanner import Scanner


class TestIntegration:
    def test_full_scan_python_project(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)

            (root / "app.py").write_text("""
import subprocess
import hashlib

def unsafe():
    user_input = request.GET.get("cmd")
    subprocess.call(user_input, shell=True)

def weak_hash():
    return hashlib.md5(b"data")

password = "supersecret123"
""")

            (root / "requirements.txt").write_text("requests==2.25.1\nflask==2.0.0\n")

            config = ScanConfig(path=root)
            scanner = Scanner(config)
            report = scanner.scan()

            assert report.summary.files_scanned >= 1
            assert report.summary.total_findings >= 0
            assert report.summary.scan_id is not None
            assert len(report.summary.languages) > 0

    def test_scan_with_vulnerable_deps(self):
        import json
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)

            (root / "app.js").write_text("const x = 1;\n")

            pkg = root / "package.json"
            pkg.write_text(json.dumps({
                "dependencies": {
                    "lodash": "^4.17.20",
                    "request": "^2.88.0",
                }
            }))

            config = ScanConfig(path=root)
            scanner = Scanner(config)
            report = scanner.scan()

            dep_names = [d["name"] for d in report.dependencies]
            assert "lodash" in dep_names
            assert "request" in dep_names

    def test_scan_with_secrets(self):
        root = Path(tempfile.mkdtemp())
        try:
            (root / "config.py").write_text("""
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
DATABASE_URL = "postgresql://admin:secret123@localhost:5432/mydb"
""")

            config = ScanConfig(path=root)
            scanner = Scanner(config)
            report = scanner.scan()

            secret_findings = [f for f in report.findings if f.category.value == "secrets"]
            assert len(secret_findings) > 0
        finally:
            import shutil
            shutil.rmtree(root, ignore_errors=True)

    def test_incremental_scan(self):
        root = Path(tempfile.mkdtemp())
        try:
            (root / "app.py").write_text("x = 1\n")

            config = ScanConfig(path=root, incremental=False)
            scanner = Scanner(config)
            report1 = scanner.scan()

            config2 = ScanConfig(path=root, incremental=True)
            scanner2 = Scanner(config2)
            report2 = scanner2.scan()

            assert report2.summary.files_scanned >= 1
        finally:
            import shutil
            shutil.rmtree(root, ignore_errors=True)

    def test_strict_mode(self):
        root = Path(tempfile.mkdtemp())
        try:
            (root / "test.py").write_text("x = 1\n")
            config = ScanConfig(path=root, strict=True)
            scanner = Scanner(config)
            report = scanner.scan()
            assert report is not None
        finally:
            import shutil
            shutil.rmtree(root, ignore_errors=True)
