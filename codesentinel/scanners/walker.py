from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterator, Optional

from codesentinel.scanners.discovery import RepoDiscovery, FileInfo
from codesentinel.utils.logger import logger


class FileWalker:
    def __init__(self, discovery: RepoDiscovery) -> None:
        self.discovery = discovery
        self.files: list[FileInfo] = []

    def walk(self) -> list[FileInfo]:
        self.files = self.discovery.scan()
        return self.files

    def by_language(self, language: str) -> Iterator[FileInfo]:
        for f in self.files:
            if f.language == language:
                yield f

    def by_extension(self, extension: str) -> Iterator[FileInfo]:
        for f in self.files:
            if f.extension == extension:
                yield f

    def filter(self, predicate: Callable[[FileInfo], bool]) -> list[FileInfo]:
        return [f for f in self.files if predicate(f)]

    @property
    def total_size(self) -> int:
        return sum(f.size for f in self.files)

    @property
    def total_lines(self) -> int:
        return sum(f.lines for f in self.files)
