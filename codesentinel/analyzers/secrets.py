from __future__ import annotations

import re
from typing import Optional

from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.scanners.discovery import FileInfo
from codesentinel.utils.logger import logger


# High-confidence patterns (keep in all modes)
SECRET_PATTERNS_HIGH: list[tuple[str, str, Severity]] = [
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", Severity.HIGH),
    (r"(?:aws_access_key_id|aws_secret_access_key)\s*=\s*['\"][^'\"]+['\"]", "AWS Credential", Severity.CRITICAL),
    (r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}", "GitHub Token", Severity.CRITICAL),
    (r"sk-[a-zA-Z0-9]{32,}", "OpenAI API Key", Severity.CRITICAL),
    (r"(?:-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)", "Private Key", Severity.CRITICAL),
    (r"(?:mongodb|postgresql|mysql|redis|amqp)://[^@\s]+@", "Database URL with credentials", Severity.CRITICAL),
    (r"AIza[0-9A-Za-z\-_]{35}", "Google API Key", Severity.HIGH),
    (r"sk_live_[a-zA-Z0-9]+", "Stripe Secret Key", Severity.CRITICAL),
    (r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}", "SendGrid API Key", Severity.HIGH),
    (r"(?:s3://|gs://)access[_-]?key", "Cloud Storage Access Key", Severity.HIGH, re.IGNORECASE),
]

# Medium-confidence patterns (may produce noise, excluded in arch-only mode)
SECRET_PATTERNS_MEDIUM: list[tuple[str, str, Severity]] = [
    (r"(?:xox[prba]-)[a-zA-Z0-9-]+", "Slack Token", Severity.HIGH),
    (r"(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "Password", Severity.HIGH),
    (r"(?:Bearer|bearer)\s+[A-Za-z0-9\-._~+/]+={0,2}", "Bearer Token", Severity.HIGH),
    (r"(?:api[_-]?key|api[_-]?secret)\s*[:=]\s*['\"][^'\"]+['\"]", "API Key/Secret", Severity.HIGH, re.IGNORECASE),
    (r"pk\.[a-zA-Z0-9]+", "Stripe Publishable Key", Severity.LOW),
    # JWT regex tightened: must look like real JWT (3 segments, longer segments)
    (r"eyJ[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}", "JWT Token", Severity.MEDIUM),
]

# Test/mock indicators — skip lines containing these
TEST_INDICATORS = re.compile(
    r"(?:test|mock|fixture|example|demo|sample|dummy|placeholder|fake|stub|localhost|example\.)",
    re.IGNORECASE,
)

CONTEXT_PATTERNS = [
    re.compile(r"(?:passwd|password|secret|token|api[_-]?key|credential)", re.IGNORECASE),
]


class SecretDetector:
    languages: Optional[set[str]] = None

    def __init__(self, arch_mode: bool = False) -> None:
        self.findings: list[Finding] = []
        self.arch_mode = arch_mode
        self._compile_patterns()

    def _compile_patterns(self) -> None:
        self.compiled: list[tuple[re.Pattern, str, Severity]] = []
        all_patterns = SECRET_PATTERNS_HIGH
        if not self.arch_mode:
            all_patterns = all_patterns + SECRET_PATTERNS_MEDIUM
        for item in all_patterns:
            if len(item) == 4:
                pat, desc, sev, flags = item
            else:
                pat, desc, sev = item
                flags = 0
            self.compiled.append((re.compile(pat, flags), desc, sev))

    def analyze(self, file_info: FileInfo) -> None:
        try:
            content = file_info.path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return

        lines = content.splitlines()
        ignore_extensions = {".md", ".rst", ".txt", ".toml", ".yaml", ".yml", ".json"}
        if file_info.extension in ignore_extensions and not file_info.rel_path.startswith(".env"):
            return

        # Skip test/mock files in arch-only mode
        if self.arch_mode and ("test" in file_info.rel_path.lower() or "mock" in file_info.rel_path.lower() or "fixture" in file_info.rel_path.lower()):
            return

        for i, line in enumerate(lines, 1):
            # Skip lines containing test indicators (only for medium-confidence patterns)
            is_test_line = bool(TEST_INDICATORS.search(line))
            for pattern, desc, severity in self.compiled:
                matches = pattern.finditer(line)
                for match in matches:
                    if is_test_line and (pattern, desc, severity) not in [(c[0], c[1], c[2]) for c in self.compiled if c[2] in (Severity.CRITICAL, Severity.HIGH)]:
                        continue
                    # Skip Django development placeholder keys
                    value = match.group(0)
                    val_match = re.search(r"['\"]([^'\"]+)['\"]", value)
                    if val_match and val_match.group(1).startswith("django-insecure-"):
                        continue
                    masked = self._mask(match.group())
                    self.findings.append(
                        Finding(
                            title="Hardcoded Secret: " + desc,
                            severity=severity,
                            confidence=Confidence.HIGH,
                            file=file_info.rel_path,
                            line=i,
                            description=f"Potential {desc} detected in source code",
                            evidence=masked[:200],
                            fix=f"Remove this {desc} and use environment variables or a secrets manager instead",
                            category=Category.SECRETS,
                        )
                    )

    def _mask(self, secret: str) -> str:
        if len(secret) <= 8:
            return "***"
        return secret[:4] + "..." + secret[-4:]
