from __future__ import annotations

import json
from pathlib import Path

from codesentinel.models.report import Report
from codesentinel.reporters.base import BaseReporter


class JSONReporter(BaseReporter):
    def generate(self) -> Path:
        output = self.output_dir / "findings.json"
        output.parent.mkdir(parents=True, exist_ok=True)

        data = self.report.to_dict()
        with output.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)

        return output
