import tempfile
from pathlib import Path

import pytest

from codesentinel.analyzers.secrets import SecretDetector
from codesentinel.scanners.discovery import FileInfo


class TestSecretDetector:
    def _make_file(self, content: str, suffix: str = ".py") -> FileInfo:
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=suffix, delete=False)
        tmp.write(content)
        tmp.close()
        fi = FileInfo(
            path=Path(tmp.name),
            rel_path="test" + suffix,
            extension=suffix,
            size=Path(tmp.name).stat().st_size,
            language="python",
        )
        return fi

    def test_detects_aws_keys(self):
        detector = SecretDetector()
        fi = self._make_file("aws_access_key_id = 'AKIAIOSFODNN7EXAMPLE'")
        detector.analyze(fi)
        Path(fi.path).unlink(missing_ok=True)
        assert len(detector.findings) >= 1

    def test_detects_github_tokens(self):
        detector = SecretDetector()
        fi = self._make_file("token = 'ghp_abcdefghijklmnopqrstuvwxyzABCD1234567890'")
        detector.analyze(fi)
        Path(fi.path).unlink(missing_ok=True)
        assert len(detector.findings) >= 1

    def test_detects_jwt_tokens(self):
        detector = SecretDetector()
        fi = self._make_file("jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwMTIzNDU2Nzg5MCJ9.dozjgNrxPmG0UMH7r2Cg6fhhiJb8K2D1LqHvKgYYiJg'")
        detector.analyze(fi)
        Path(fi.path).unlink(missing_ok=True)
        assert len(detector.findings) >= 1

    def test_detects_private_keys(self):
        detector = SecretDetector()
        fi = self._make_file("-----BEGIN RSA PRIVATE KEY-----")
        detector.analyze(fi)
        Path(fi.path).unlink(missing_ok=True)
        assert len(detector.findings) >= 1

    def test_detects_database_urls(self):
        detector = SecretDetector()
        fi = self._make_file("DATABASE_URL = 'postgresql://user:pass@localhost/mydb'")
        detector.analyze(fi)
        Path(fi.path).unlink(missing_ok=True)
        assert len(detector.findings) >= 1

    def test_masks_secrets_in_evidence(self):
        detector = SecretDetector()
        fi = self._make_file("token = 'ghp_abcdefghijklmnopqrstuvwxyzABCD1234567890'")
        detector.analyze(fi)
        Path(fi.path).unlink(missing_ok=True)
        if detector.findings:
            assert "..." in detector.findings[0].evidence
