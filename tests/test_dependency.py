import tempfile
from pathlib import Path

import pytest

from codesentinel.dependency.auditor import DependencyAuditor


class TestDependencyAuditor:
    def test_requirements_txt(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            req_file = Path(tmpdir) / "requirements.txt"
            req_file.write_text("requests==2.25.1\nflask==2.0.0\n")
            auditor = DependencyAuditor(Path(tmpdir))
            deps = auditor.audit()
            assert len(deps) >= 2
            names = [d["name"] for d in deps]
            assert "requests" in names
            assert "flask" in names

    def test_package_json(self):
        import json
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg = Path(tmpdir) / "package.json"
            pkg.write_text(json.dumps({
                "dependencies": {
                    "lodash": "^4.17.20",
                    "express": "^4.17.1",
                }
            }))
            auditor = DependencyAuditor(Path(tmpdir))
            deps = auditor.audit()
            names = [d["name"] for d in deps]
            assert "lodash" in names
            assert "express" in names

    def test_pyproject_toml(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pp = Path(tmpdir) / "pyproject.toml"
            pp.write_text("""[project]
name = "test"
version = "1.0.0"
dependencies = [
    "requests>=2.28.0",
    "click>=8.0",
]
""")
            auditor = DependencyAuditor(Path(tmpdir))
            deps = auditor.audit()
            assert len(deps) >= 2

    def test_vulnerable_dependency_detected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg = Path(tmpdir) / "package.json"
            pkg.write_text('{"dependencies": {"lodash": "^4.17.20"}}')
            auditor = DependencyAuditor(Path(tmpdir))
            deps = auditor.audit()
            lodash = next(d for d in deps if d["name"] == "lodash")
            assert lodash.get("vulnerable") is True
            assert len(auditor.findings) >= 1

    def test_abandoned_package_detected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg = Path(tmpdir) / "package.json"
            pkg.write_text('{"dependencies": {"request": "^2.88.0"}}')
            auditor = DependencyAuditor(Path(tmpdir))
            deps = auditor.audit()
            req = next(d for d in deps if d["name"] == "request")
            assert req.get("abandoned") is True
