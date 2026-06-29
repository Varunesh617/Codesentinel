# Copyright (c) 2025 CodeSentinel Contributors
# SPDX-License-Identifier: MIT

"""Comprehensive metrics collection and reporting for training pipeline."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from codesentinel.training.models import TrainingConfig
from codesentinel.utils.logger import logger

console = Console()


class TrainingMetrics:
    """Collects and reports comprehensive training metrics."""

    def __init__(self, config: TrainingConfig) -> None:
        self.config = config
        self.start_time = datetime.now(timezone.utc)
        self.end_time: Optional[datetime] = None
        self.metrics: dict[str, Any] = {
            "config": config.model_dump(),
            "start_time": self.start_time.isoformat(),
            "end_time": None,
            "duration_seconds": 0,
            "collection": {},
            "analysis": {},
            "extraction": {},
            "generation": {},
            "validation": {},
            "errors": [],
        }

    def record_collection_metrics(
        self,
        repos_attempted: int,
        repos_successful: int,
        commits_collected: int,
        total_files_changed: int,
        rate_limit_hits: int = 0,
    ) -> None:
        """Record metrics from the collection phase."""
        self.metrics["collection"] = {
            "repos_attempted": repos_attempted,
            "repos_successful": repos_successful,
            "repos_failed": repos_attempted - repos_successful,
            "success_rate": round((repos_successful / repos_attempted) * 100, 1) if repos_attempted > 0 else 0,
            "commits_collected": commits_collected,
            "avg_commits_per_repo": round(commits_collected / repos_successful, 1) if repos_successful > 0 else 0,
            "total_files_changed": total_files_changed,
            "avg_files_per_commit": round(total_files_changed / commits_collected, 1) if commits_collected > 0 else 0,
            "rate_limit_hits": rate_limit_hits,
        }

    def record_analysis_metrics(
        self,
        hunks_analyzed: int,
        hunks_with_vulnerabilities: int,
        categories_detected: list[str],
    ) -> None:
        """Record metrics from the diff analysis phase."""
        category_counts: dict[str, int] = {}
        for cat in categories_detected:
            category_counts[cat] = category_counts.get(cat, 0) + 1

        self.metrics["analysis"] = {
            "hunks_analyzed": hunks_analyzed,
            "hunks_with_vulnerabilities": hunks_with_vulnerabilities,
            "vulnerability_rate": round((hunks_with_vulnerabilities / hunks_analyzed) * 100, 1) if hunks_analyzed > 0 else 0,
            "categories_detected": list(category_counts.keys()),
            "category_distribution": category_counts,
        }

    def record_extraction_metrics(
        self,
        patterns_mined: int,
        patterns_by_category: dict[str, int],
        patterns_by_language: dict[str, int],
        avg_pattern_occurrences: float,
    ) -> None:
        """Record metrics from the pattern extraction phase."""
        self.metrics["extraction"] = {
            "patterns_mined": patterns_mined,
            "patterns_by_category": patterns_by_category,
            "patterns_by_language": patterns_by_language,
            "avg_pattern_occurrences": round(avg_pattern_occurrences, 2),
            "dominant_category": max(patterns_by_category.items(), key=lambda x: x[1])[0] if patterns_by_category else "none",
            "dominant_language": max(patterns_by_language.items(), key=lambda x: x[1])[0] if patterns_by_language else "none",
        }

    def record_generation_metrics(
        self,
        detectors_generated: int,
        detectors_by_category: dict[str, int],
        avg_patterns_per_detector: float,
    ) -> None:
        """Record metrics from the rule generation phase."""
        self.metrics["generation"] = {
            "detectors_generated": detectors_generated,
            "detectors_by_category": detectors_by_category,
            "avg_patterns_per_detector": round(avg_patterns_per_detector, 2),
        }

    def record_validation_metrics(
        self,
        total_patterns: int,
        true_positives: int,
        false_positives: int,
        category_metrics: dict[str, dict],
    ) -> None:
        """Record metrics from the validation phase."""
        overall_rate = (true_positives / (true_positives + false_positives)) * 100 if (true_positives + false_positives) > 0 else 0

        self.metrics["validation"] = {
            "total_patterns_tested": total_patterns,
            "true_positives": true_positives,
            "false_positives": false_positives,
            "overall_match_rate": round(overall_rate, 1),
            "category_metrics": category_metrics,
            "high_quality_patterns": sum(1 for m in category_metrics.values() if m.get("match_rate", 0) >= 70),
            "medium_quality_patterns": sum(1 for m in category_metrics.values() if 40 <= m.get("match_rate", 0) < 70),
            "low_quality_patterns": sum(1 for m in category_metrics.values() if m.get("match_rate", 0) < 40),
        }

    def record_error(self, phase: str, error: str) -> None:
        """Record an error that occurred during training."""
        self.metrics["errors"].append({
            "phase": phase,
            "error": error,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    def finalize(self) -> None:
        """Finalize metrics and calculate duration."""
        self.end_time = datetime.now(timezone.utc)
        self.metrics["end_time"] = self.end_time.isoformat()
        self.metrics["duration_seconds"] = round((self.end_time - self.start_time).total_seconds(), 2)

    def save(self, output_dir: Path) -> Path:
        """Save metrics to a JSON file."""
        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = output_dir / f"training_metrics_{timestamp}.json"
        filepath.write_text(json.dumps(self.metrics, indent=2, default=str), encoding="utf-8")
        return filepath

    def print_summary(self) -> None:
        """Print a comprehensive metrics summary."""
        self.finalize()

        console.print()
        console.print(Panel.fit(
            "[bold cyan]Training Metrics Summary[/bold cyan]",
            border_style="cyan",
        ))

        # Overview table
        overview = Table(title="Overview", show_header=True)
        overview.add_column("Metric", style="bold")
        overview.add_column("Value")

        overview.add_row("Duration", f"{self.metrics['duration_seconds']}s")
        overview.add_row("Repos Attempted", str(self.metrics["collection"].get("repos_attempted", 0)))
        overview.add_row("Repos Successful", str(self.metrics["collection"].get("repos_successful", 0)))
        overview.add_row("Success Rate", f"{self.metrics['collection'].get('success_rate', 0)}%")
        overview.add_row("Commits Collected", str(self.metrics["collection"].get("commits_collected", 0)))
        overview.add_row("Hunks Analyzed", str(self.metrics["analysis"].get("hunks_analyzed", 0)))
        overview.add_row("Patterns Mined", str(self.metrics["extraction"].get("patterns_mined", 0)))
        overview.add_row("Detectors Generated", str(self.metrics["generation"].get("detectors_generated", 0)))
        overview.add_row("Overall Match Rate", f"{self.metrics['validation'].get('overall_match_rate', 0)}%")

        console.print(overview)

        # Category distribution
        if self.metrics["extraction"].get("patterns_by_category"):
            cat_table = Table(title="Pattern Distribution by Category", show_header=True)
            cat_table.add_column("Category", style="bold")
            cat_table.add_column("Count")
            cat_table.add_column("Percentage")

            total = sum(self.metrics["extraction"]["patterns_by_category"].values())
            for cat, count in sorted(self.metrics["extraction"]["patterns_by_category"].items(), key=lambda x: x[1], reverse=True):
                pct = round((count / total) * 100, 1) if total > 0 else 0
                cat_table.add_row(cat, str(count), f"{pct}%")

            console.print(cat_table)

        # Language distribution
        if self.metrics["extraction"].get("patterns_by_language"):
            lang_table = Table(title="Pattern Distribution by Language", show_header=True)
            lang_table.add_column("Language", style="bold")
            lang_table.add_column("Count")
            lang_table.add_column("Percentage")

            total = sum(self.metrics["extraction"]["patterns_by_language"].values())
            for lang, count in sorted(self.metrics["extraction"]["patterns_by_language"].items(), key=lambda x: x[1], reverse=True):
                pct = round((count / total) * 100, 1) if total > 0 else 0
                lang_table.add_row(lang, str(count), f"{pct}%")

            console.print(lang_table)

        # Validation quality breakdown
        if self.metrics["validation"]:
            val_table = Table(title="Pattern Quality Breakdown", show_header=True)
            val_table.add_column("Quality", style="bold")
            val_table.add_column("Count")

            val_table.add_row("High (≥70%)", str(self.metrics["validation"].get("high_quality_patterns", 0)))
            val_table.add_row("Medium (40-70%)", str(self.metrics["validation"].get("medium_quality_patterns", 0)))
            val_table.add_row("Low (<40%)", str(self.metrics["validation"].get("low_quality_patterns", 0)))

            console.print(val_table)

        # Errors if any
        if self.metrics["errors"]:
            console.print()
            console.print(Panel.fit(
                f"[bold red]Errors Encountered: {len(self.metrics['errors'])}[/bold red]",
                border_style="red",
            ))
            for error in self.metrics["errors"][:5]:  # Show first 5 errors
                console.print(f"  [dim]{error['phase']}: {error['error']}[/dim]")
            if len(self.metrics["errors"]) > 5:
                console.print(f"  [dim]... and {len(self.metrics['errors']) - 5} more[/dim]")

    def get_health_score(self) -> float:
        """Calculate an overall health score (0-100) for the training run."""
        scores = []

        # Collection success rate (0-30 points)
        coll_success = self.metrics["collection"].get("success_rate", 0)
        scores.append((coll_success / 100) * 30)

        # Vulnerability detection rate (0-20 points)
        vuln_rate = self.metrics["analysis"].get("vulnerability_rate", 0)
        scores.append((vuln_rate / 100) * 20)

        # Pattern mining yield (0-20 points)
        patterns = self.metrics["extraction"].get("patterns_mined", 0)
        commits = self.metrics["collection"].get("commits_collected", 1)
        pattern_yield = min((patterns / commits) * 10, 100) if commits > 0 else 0
        scores.append((pattern_yield / 100) * 20)

        # Validation match rate (0-30 points)
        match_rate = self.metrics["validation"].get("overall_match_rate", 0)
        scores.append((match_rate / 100) * 30)

        return round(sum(scores), 1)
