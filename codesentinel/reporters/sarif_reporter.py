from __future__ import annotations

import json
from pathlib import Path
from datetime import datetime

from codesentinel.models.finding import Severity
from codesentinel.models.report import Report
from codesentinel.reporters.base import BaseReporter

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


_LEVEL_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_RULE_CATEGORIES = {
    "security": "Security",
    "code_quality": "Code Quality",
    "architecture": "Architecture",
    "dependency": "Dependency",
    "secrets": "Secrets",
    "performance": "Performance",
    "best_practice": "Best Practice",
}


class SARIFReporter(BaseReporter):
    def generate(self) -> Path:
        output = self.output_dir / "results.sarif"
        output.parent.mkdir(parents=True, exist_ok=True)

        doc = self._build()
        with output.open("w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, default=str)

        return output

    def _build(self) -> dict:
        rules: list[dict] = []
        rule_ids: set[str] = set()
        results: list[dict] = []

        for finding in self.report.findings:
            rule_id = finding.category.value.upper()
            if rule_id not in rule_ids:
                rule_ids.add(rule_id)
                rules.append({
                    "id": rule_id,
                    "name": _RULE_CATEGORIES.get(finding.category.value, finding.category.value),
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "defaultConfiguration": {"level": _LEVEL_MAP.get(finding.severity, "warning")},
                    "properties": {
                        "tags": [finding.category.value, finding.severity.value],
                        "precision": finding.confidence.value,
                    },
                })

            locations = []
            if finding.file:
                loc = {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.file},
                    }
                }
                if finding.line:
                    loc["physicalLocation"]["region"] = {
                        "startLine": finding.line,
                        "endLine": finding.end_line or finding.line,
                    }
                if finding.code_snippet:
                    loc["physicalLocation"]["region"]["snippet"] = {
                        "text": finding.code_snippet
                    }
                locations.append(loc)

            result = {
                "ruleId": rule_id,
                "ruleIndex": list(rule_ids).index(rule_id),
                "level": _LEVEL_MAP.get(finding.severity, "warning"),
                "message": {"text": finding.description or finding.title},
                "locations": locations,
            }

            if finding.fix:
                result["fixes"] = [{
                    "description": {"text": finding.fix},
                }]

            if finding.cwe:
                result["properties"] = {"cwe": finding.cwe}

            results.append(result)

        return {
            "$schema": SARIF_SCHEMA,
            "version": SARIF_VERSION,
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeSentinel",
                        "version": "1.0.0",
                        "informationUri": "https://opencode.ai",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [{
                    "executionSuccessful": True,
                    "startTimeUtc": str(self.report.summary.timestamp) if self.report.summary.timestamp else str(datetime.now()),
                    "endTimeUtc": str(datetime.now()),
                }],
                "artifacts": [
                    {"location": {"uri": f.file}, "length": -1}
                    for f in self.report.findings if f.file
                ],
            }]
        }
