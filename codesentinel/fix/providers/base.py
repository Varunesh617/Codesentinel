from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from codesentinel.models.finding import Finding


class FixProvider(ABC):
    name: str = ""

    @abstractmethod
    def generate_fix(self, finding: Finding, code_lines: list[str], context_lines: int = 5) -> str | None:
        pass

    @abstractmethod
    def is_available(self) -> bool:
        pass

    def generate_full_file_fix(
        self,
        file_content: str,
        findings: list[Finding],
        file_path: Path,
        retry_msg: str = "",
    ) -> Optional[str]:
        return None

    def build_context(self, finding: Finding, code_lines: list[str], context_lines: int = 5) -> str:
        start = max(0, finding.line - context_lines - 1)
        end = min(len(code_lines), finding.line + context_lines)
        return "\n".join(
            f"{i + 1}:{code_lines[i]}"
            for i in range(start, end)
        )
