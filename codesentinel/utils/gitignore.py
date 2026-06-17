from __future__ import annotations

from pathlib import Path
from typing import Optional

import pathspec


class GitIgnoreMatcher:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.spec: Optional[pathspec.PathSpec] = None
        self._load()

    def _load(self) -> None:
        gitignore_path = self.root / ".gitignore"
        patterns = ["node_modules/", ".git/", "__pycache__/", ".venv/", "venv/", ".tox/", "*.pyc", "*.pyo", ".DS_Store", ".codesentinel_cache/"]

        if gitignore_path.exists():
            with gitignore_path.open("r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            patterns.extend(
                line.strip() for line in lines if line.strip() and not line.startswith("#")
            )

        self.spec = pathspec.PathSpec.from_lines("gitignore", patterns)

    def is_ignored(self, path: Path) -> bool:
        try:
            rel = str(path.resolve().relative_to(self.root))
            if self.spec and self.spec.match_file(rel):
                return True

            return False
        except (ValueError, OSError):
            return False


def load_gitignore_patterns(root: Path) -> GitIgnoreMatcher:
    return GitIgnoreMatcher(root)
