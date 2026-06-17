from __future__ import annotations

from abc import ABC, abstractmethod

from codesentinel.models.finding import Finding


class CloudProvider(ABC):
    name: str = ""

    @abstractmethod
    def scan(self) -> list[Finding]:
        pass

    @abstractmethod
    def is_available(self) -> bool:
        pass
