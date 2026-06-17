from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseParser(ABC):
    @abstractmethod
    def parse(self, content: str, file_path: str) -> dict[str, Any]:
        pass

    @abstractmethod
    def extract_imports(self, content: str) -> list[str]:
        pass

    @abstractmethod
    def extract_functions(self, content: str) -> list[dict[str, Any]]:
        pass

    @abstractmethod
    def extract_classes(self, content: str) -> list[dict[str, Any]]:
        pass
