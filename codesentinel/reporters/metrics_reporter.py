from __future__ import annotations

import csv
from pathlib import Path

from codesentinel.models.report import Report
from codesentinel.reporters.base import BaseReporter


class MetricsReporter(BaseReporter):
    def generate(self) -> Path:
        output = self.output_dir / "metrics.csv"
        output.parent.mkdir(parents=True, exist_ok=True)

        with output.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Metric", "Value"])
            writer.writerow(["scan_id", self.report.summary.scan_id])
            writer.writerow(["timestamp", self.report.summary.timestamp.isoformat()])
            writer.writerow(["duration_ms", self.report.summary.duration_ms])
            writer.writerow(["files_scanned", self.report.summary.files_scanned])
            writer.writerow(["dirs_scanned", self.report.summary.dirs_scanned])
            writer.writerow(["total_findings", self.report.summary.total_findings])
            writer.writerow(["critical", self.report.summary.severity_distribution.critical])
            writer.writerow(["high", self.report.summary.severity_distribution.high])
            writer.writerow(["medium", self.report.summary.severity_distribution.medium])
            writer.writerow(["low", self.report.summary.severity_distribution.low])
            writer.writerow(["informational", self.report.summary.severity_distribution.informational])
            writer.writerow([])
            writer.writerow(["Finding ID", "Title", "Severity", "Confidence", "File", "Line", "Category", "CWE"])
            for f in self.report.findings:
                writer.writerow([f.id, f.title, f.severity.value, f.confidence.value, f.file, f.line, f.category.value, f.cwe])

        return output
