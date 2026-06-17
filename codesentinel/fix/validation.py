from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from codesentinel.models.finding import Finding
from codesentinel.scanners.discovery import FileInfo
from codesentinel.utils.logger import logger


class ValidationResult:
    def __init__(
        self,
        valid: bool = False,
        original_finding_gone: bool = False,
        new_findings: Optional[list[Finding]] = None,
    ) -> None:
        self.valid = valid
        self.original_finding_gone = original_finding_gone
        self.new_findings = new_findings or []


class FixValidator:
    def __init__(self) -> None:
        from codesentinel.analyzers.security import SecurityAnalyzer
        self.security = SecurityAnalyzer()

    def validate(
        self,
        finding: Finding,
        fix_code: str,
        file_path: Path,
    ) -> ValidationResult:
        try:
            original_lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception as e:
            logger.debug("Cannot read file for validation: %s", e)
            return ValidationResult()

        patched_lines = self._apply_patch(original_lines, finding.line, fix_code)
        if patched_lines is None:
            return ValidationResult()

        patched_text = "\n".join(patched_lines)

        fi = FileInfo(
            path=file_path,
            rel_path=str(file_path),
            extension=file_path.suffix,
            size=len(patched_text.encode("utf-8")),
            language=self._detect_language(file_path),
        )

        new_findings = self.security.analyze(fi)

        original_still_exists = any(
            f.title == finding.title and f.line == finding.line
            for f in new_findings
        )

        other_new = [
            f for f in new_findings
            if not (f.title == finding.title and f.line == finding.line)
        ]

        return ValidationResult(
            valid=not original_still_exists,
            original_finding_gone=not original_still_exists,
            new_findings=other_new,
        )

    def _apply_patch(
        self,
        lines: list[str],
        line_num: int,
        fix_code: str,
    ) -> Optional[list[str]]:
        if line_num < 1 or line_num > len(lines):
            return None

        fix_lines = fix_code.strip().splitlines()
        if not fix_lines:
            return None

        if len(fix_lines) == 1:
            patched = list(lines)
            patched[line_num - 1] = fix_lines[0]
            return patched

        before = lines[: line_num - 1]
        after = lines[line_num:]
        return before + fix_lines + after

    def _detect_language(self, file_path: Path) -> str:
        ext = file_path.suffix.lower()
        mapping = {
            ".py": "python",
            ".pyw": "python",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".go": "go",
            ".java": "java",
            ".rs": "rust",
        }
        return mapping.get(ext, "unknown")
