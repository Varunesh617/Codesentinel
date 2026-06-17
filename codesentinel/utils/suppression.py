from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from codesentinel.models.finding import Finding

DISABLE_LINE_RE = re.compile(r"#\s*codesentinel-disable-line(?:\s+(.+))?$", re.IGNORECASE)
DISABLE_NEXT_RE = re.compile(r"#\s*codesentinel-disable-next-line(?:\s+(.+))?$", re.IGNORECASE)
DISABLE_START_RE = re.compile(r"#\s*codesentinel-disable-start(?:\s+(.+))?$", re.IGNORECASE)
DISABLE_END_RE = re.compile(r"#\s*codesentinel-disable-end", re.IGNORECASE)


class SuppressionChecker:
    def __init__(self) -> None:
        self._cache: dict[str, list[int]] = {}
        self._detector_cache: dict[str, dict[str, list[int]]] = {}

    def is_suppressed(self, finding: Finding, file_path: Path) -> bool:
        try:
            path_key = str(file_path.resolve())
        except Exception:
            return False
        return self._check_file(path_key, finding)

    def _check_file(self, path_key: str, finding: Finding) -> bool:
        if path_key not in self._cache:
            self._load_file(path_key)

        if finding.line in (self._cache.get(path_key) or []):
            return True

        detector_suppressed = (self._detector_cache.get(path_key, {}).get(finding.title) or [])
        if finding.line in detector_suppressed:
            return True

        return False

    def _load_file(self, path_key: str) -> None:
        try:
            content = Path(path_key).read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            self._cache[path_key] = []
            self._detector_cache[path_key] = {}
            return

        suppressed_lines: list[int] = []
        detector_suppressed: dict[str, list[int]] = {}
        in_block = False
        block_detectors: Optional[list[str]] = None

        for i, line in enumerate(content):
            line_num = i + 1

            if DISABLE_END_RE.search(line):
                in_block = False
                block_detectors = None
                continue

            if in_block:
                if block_detectors:
                    for d in block_detectors:
                        detector_suppressed.setdefault(d, []).append(line_num)
                else:
                    suppressed_lines.append(line_num)
                continue

            m = DISABLE_START_RE.search(line)
            if m:
                in_block = True
                if m.group(1):
                    block_detectors = [d.strip() for d in m.group(1).split(",")]
                else:
                    block_detectors = None
                continue

            m = DISABLE_NEXT_RE.search(line)
            if m:
                target_line = line_num + 1
                if m.group(1):
                    detectors = [d.strip() for d in m.group(1).split(",")]
                    for d in detectors:
                        detector_suppressed.setdefault(d, []).append(target_line)
                else:
                    suppressed_lines.append(target_line)
                continue

            m = DISABLE_LINE_RE.search(line)
            if m:
                if m.group(1):
                    detectors = [d.strip() for d in m.group(1).split(",")]
                    for d in detectors:
                        detector_suppressed.setdefault(d, []).append(line_num)
                else:
                    suppressed_lines.append(line_num)
                continue

        self._cache[path_key] = suppressed_lines
        self._detector_cache[path_key] = detector_suppressed
