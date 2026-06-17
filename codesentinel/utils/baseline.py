from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from codesentinel.models.finding import Finding
from codesentinel.utils.logger import logger


class BaselineComparator:
    def __init__(self, baseline_path: Path) -> None:
        self.known: set[tuple[str, str, int]] = set()
        self._load(baseline_path)

    def _load(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception as e:
            logger.warning("Could not load baseline %s: %s", path, e)
            return
        findings = data.get("findings", data if isinstance(data, list) else [])
        for item in findings:
            if isinstance(item, dict):
                title = item.get("title", "")
                file = item.get("file", "")
                line = int(item.get("line", 0))
                if title and file:
                    self.known.add((title, file, line))
        logger.info("Loaded baseline with %d known findings from %s", len(self.known), path)

    def is_known(self, finding: Finding) -> bool:
        return (finding.title, finding.file, finding.line) in self.known


def filter_baseline(findings: list[Finding], baseline_path: Optional[Path]) -> list[Finding]:
    if not baseline_path or not baseline_path.exists():
        return findings
    comparator = BaselineComparator(baseline_path)
    filtered = [f for f in findings if not comparator.is_known(f)]
    skipped = len(findings) - len(filtered)
    if skipped:
        logger.info("Baseline suppressed %d previously-known findings", skipped)
    return filtered
