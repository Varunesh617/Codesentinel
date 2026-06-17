from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from codesentinel.models.report import Report


class BaseReporter(ABC):
    def __init__(self, report: Report, output_dir: Path) -> None:
        self.report = report
        self.output_dir = output_dir

    @abstractmethod
    def generate(self) -> Path:
        pass
