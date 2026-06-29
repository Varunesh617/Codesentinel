# Copyright (c) 2025 CodeSentinel Contributors
# SPDX-License-Identifier: MIT

"""Validates generated rules against benchmark repositories and existing findings."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.scanners.discovery import FileInfo, LANGUAGE_MAP, SPECIAL_FILES
from codesentinel.training.models import MinedPattern, TrainingConfig, TrainedDetector, VulnCategory
from codesentinel.utils.logger import logger

console = Console()


class RuleValidator:
    """Tests mined patterns against benchmark repos to validate detection quality."""

    def __init__(self, config: TrainingConfig) -> None:
        self.config = config

    def validate(self, patterns: list[MinedPattern], benchmark_repos: list[Path]) -> dict:
        results = []
        total_tp = 0
        total_fp = 0
        total_fn = 0
        total_tn = 0

        # Group patterns by category for better metrics
        category_stats: dict[str, dict] = {}

        for pattern in patterns:
            tp = 0
            fp = 0
            test_cases = 0

            for repo_path in benchmark_repos:
                if not repo_path.exists():
                    continue
                findings = self._test_pattern_on_repo(pattern, repo_path)
                for f_data in findings:
                    test_cases += 1
                    is_tp = self._check_if_true_positive(f_data, repo_path, pattern)
                    if is_tp:
                        tp += 1
                    else:
                        fp += 1

            match_rate = (tp / (tp + fp)) * 100 if (tp + fp) > 0 else 0.0
            pattern.match_rate = match_rate
            pattern.false_positive_rate = (fp / (tp + fp)) * 100 if (tp + fp) > 0 else 0.0

            # Track category stats
            cat = pattern.category.value
            if cat not in category_stats:
                category_stats[cat] = {"tp": 0, "fp": 0, "patterns": 0}
            category_stats[cat]["tp"] += tp
            category_stats[cat]["fp"] += fp
            category_stats[cat]["patterns"] += 1

            results.append({
                "category": pattern.category.value,
                "language": pattern.language,
                "samples": pattern.source_count,
                "true_positives": tp,
                "false_positives": fp,
                "match_rate": round(match_rate, 1),
                "fp_rate": round(pattern.false_positive_rate, 1),
            })

            total_tp += tp
            total_fp += fp

        overall_rate = (total_tp / (total_tp + total_fp)) * 100 if (total_tp + total_fp) > 0 else 0.0

        # Calculate per-category metrics
        category_metrics = {}
        for cat, stats in category_stats.items():
            cat_rate = (stats["tp"] / (stats["tp"] + stats["fp"])) * 100 if (stats["tp"] + stats["fp"]) > 0 else 0.0
            category_metrics[cat] = {
                "patterns": stats["patterns"],
                "true_positives": stats["tp"],
                "false_positives": stats["fp"],
                "match_rate": round(cat_rate, 1),
            }

        summary = {
            "total_patterns": len(patterns),
            "total_tp": total_tp,
            "total_fp": total_fp,
            "overall_match_rate": round(overall_rate, 1),
            "category_metrics": category_metrics,
            "details": results,
        }

        return summary

    def _test_pattern_on_repo(self, pattern: MinedPattern, repo_path: Path) -> list[dict]:
        findings: list[dict] = []
        try:
            regex = re.compile(pattern.regex_pattern, re.IGNORECASE)
        except re.error:
            return findings

        ext_map = {v: k for k, v in LANGUAGE_MAP.items()}
        ext_map.update({v: k for k, v in SPECIAL_FILES.items()})

        for file_path in repo_path.rglob("*"):
            if file_path.is_dir() or file_path.is_symlink():
                continue
            if any(part.startswith(".") for part in file_path.parts):
                continue
            if file_path.suffix.lower() not in {".py", ".js", ".ts", ".go", ".java", ".rs", ".cs", ".php", ".rb"}:
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

            rel = str(file_path.relative_to(repo_path))
            for i, line in enumerate(content.split("\n"), 1):
                if regex.search(line):
                    findings.append({
                        "file": rel,
                        "line": i,
                        "code": line.strip()[:200],
                        "pattern": pattern.regex_pattern,
                        "category": pattern.category.value,
                    })
        return findings

    def _check_if_true_positive(self, finding: dict, repo_path: Path, pattern: MinedPattern) -> bool:
        code = finding.get("code", "")
        file_path = finding.get("file", "")

        fp_indicators = [
            "test_", "_test", "spec_", "_spec", "example", "fixture",
            "mock", "stub", "fake", "dummy", "vendor",
        ]
        for indicator in fp_indicators:
            if indicator in file_path.lower():
                return False

        lines = code.lower()
        safe_indicators = {
            VulnCategory.SQL_INJECTION: ["?", "%s", "params", "parameters", "parameterized"],
            VulnCategory.COMMAND_INJECTION: ["shlex.quote", "shell=false"],
            VulnCategory.XSS: ["escape", "sanitize", "textcontent"],
            VulnCategory.PATH_TRAVERSAL: ["realpath", "normpath", "resolve"],
        }

        safe_words = safe_indicators.get(pattern.category, [])
        if any(s in lines for s in safe_words):
            return False

        return True

    def print_results(self, summary: dict) -> None:
        console.print(Panel.fit(
            "[bold]Validation Results[/bold]\n"
            f"Patterns tested: {summary['total_patterns']}\n"
            f"True Positives:  {summary['total_tp']}\n"
            f"False Positives: {summary['total_fp']}\n"
            f"Match Rate:      {summary['overall_match_rate']}%",
            border_style="cyan",
        ))

        # Print category metrics if available
        if "category_metrics" in summary and summary["category_metrics"]:
            cat_table = Table(title="Per-Category Metrics", show_header=True)
            cat_table.add_column("Category", style="bold")
            cat_table.add_column("Patterns")
            cat_table.add_column("TP")
            cat_table.add_column("FP")
            cat_table.add_column("Match %")

            for cat, metrics in summary["category_metrics"].items():
                style = "green" if metrics["match_rate"] >= 70 else ("yellow" if metrics["match_rate"] >= 40 else "red")
                cat_table.add_row(
                    cat,
                    str(metrics["patterns"]),
                    str(metrics["true_positives"]),
                    str(metrics["false_positives"]),
                    f"[{style}]{metrics['match_rate']}%[/{style}]",
                )
            console.print(cat_table)

        table = Table(title="Per-Pattern Validation", show_header=True)
        table.add_column("Category", style="bold")
        table.add_column("Language")
        table.add_column("Samples")
        table.add_column("TP")
        table.add_column("FP")
        table.add_column("Match %")

        for d in summary["details"]:
            style = "green" if d["match_rate"] >= 70 else ("yellow" if d["match_rate"] >= 40 else "red")
            table.add_row(
                d["category"],
                d["language"],
                str(d["samples"]),
                str(d["true_positives"]),
                str(d["false_positives"]),
                f"[{style}]{d['match_rate']}%[/{style}]",
            )
        console.print(table)
