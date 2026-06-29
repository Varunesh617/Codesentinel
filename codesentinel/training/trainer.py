# Copyright (c) 2025 CodeSentinel Contributors
# SPDX-License-Identifier: MIT

"""Orchestrates the full training pipeline: collect → analyze → extract → generate → validate."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn,
)

from codesentinel.training.collector import CheckpointManager, CommitCollector, LocalGitCollector
from codesentinel.training.diff_analyzer import DiffAnalyzer
from codesentinel.training.metrics import TrainingMetrics
from codesentinel.training.models import MinedPattern, TrainedDetector, TrainingConfig, VulnCategory
from codesentinel.training.pattern_extractor import PatternExtractor
from codesentinel.training.rule_generator import RuleGenerator
from codesentinel.training.validator import RuleValidator
from codesentinel.utils.logger import logger

console = Console()


class Trainer:
    """End-to-end training pipeline for CodeSentinel."""

    def __init__(self, config: Optional[TrainingConfig] = None) -> None:
        self.config = config or TrainingConfig()
        self.checkpoint: Optional[CheckpointManager] = None
        if self.config.resume:
            cp_path = Path(self.config.checkpoint_file)
            self.checkpoint = CheckpointManager(cp_path)
        self.collector = CommitCollector(self.config, checkpoint=self.checkpoint)
        self.local_collector = LocalGitCollector(self.config)
        self.diff_analyzer = DiffAnalyzer(self.config)
        self.pattern_extractor = PatternExtractor(self.config)
        self.rule_generator = RuleGenerator(self.config)
        self.validator = RuleValidator(self.config)
        self.metrics = TrainingMetrics(self.config)

        self.commits: list = []
        self.hunks: list = []
        self.patterns: list[MinedPattern] = []
        self.detectors: list[TrainedDetector] = []

    def run(self) -> dict:
        console.print(Panel.fit(
            "[bold cyan]CodeSentinel Training Pipeline[/bold cyan]",
            border_style="cyan",
        ))

        # Step 1: Collect commits
        with console.status("[bold]Step 1/5: Collecting commits from GitHub repositories...") as status:
            self.commits = self._collect()
            console.print(f"  [green]Collected {len(self.commits)} security-related commits[/green]")
            if self.config.save_intermediate:
                self._save_intermediate("commits", self.commits)

        # Step 2: Analyze diffs
        with console.status("[bold]Step 2/5: Analyzing diffs for vulnerable patterns...") as _:
            self.hunks = self._analyze_diffs()
            console.print(f"  [green]Extracted {len(self.hunks)} diff hunks with vulnerable patterns[/green]")
            if self.config.save_intermediate:
                self._save_intermediate("hunks", [h.model_dump() for h in self.hunks])

        # Step 3: Extract patterns
        with console.status("[bold]Step 3/5: Mining common patterns from diffs...") as _:
            self.patterns = self._extract_patterns()
            console.print(f"  [green]Mined {len(self.patterns)} distinct security patterns[/green]")
            if self.config.save_intermediate:
                self._save_intermediate("patterns", [p.model_dump() for p in self.patterns])

        # Step 4: Generate rules
        with console.status("[bold]Step 4/5: Generating CodeSentinel detectors...") as _:
            self.detectors = self._generate_rules()
            console.print(f"  [green]Generated {len(self.detectors)} detector classes[/green]")

        # Step 5: Validate
        with console.status("[bold]Step 5/5: Validating patterns against benchmarks...") as _:
            validation = self._validate()
            console.print(f"  [green]Validation complete: {validation.get('overall_match_rate', 0)}% match rate[/green]")
            if self.config.enable_progress:
                self.validator.print_results(validation)

        # Print summary
        self._print_summary()

        # Save outputs
        output_dir = self._save_outputs()

        return {
            "commits_collected": len(self.commits),
            "hunks_analyzed": len(self.hunks),
            "patterns_mined": len(self.patterns),
            "detectors_generated": len(self.detectors),
            "validation": validation,
            "output_dir": str(output_dir),
        }

    def _collect(self) -> list:
        repos_included = min(self.config.max_repos, 100)
        console.print(f"  [dim]Scanning up to {repos_included} repositories...[/dim]")

        try:
            commits = self.collector.collect()

            if self.config.include_benchmark:
                bench_dir = Path("benchmark_repos")
                if bench_dir.exists():
                    for repo_dir in bench_dir.iterdir():
                        if repo_dir.is_dir() and (repo_dir / ".git").exists():
                            local_commits = self.local_collector.collect_from_local(repo_dir)
                            commits.extend(local_commits)
                            console.print(f"  [dim]  {repo_dir.name}: {len(local_commits)} commits[/dim]")

            # Record collection metrics
            total_files = sum(len(c.files_changed) for c in commits)
            self.metrics.record_collection_metrics(
                repos_attempted=repos_included,
                repos_successful=len(set(c.repo for c in commits)),
                commits_collected=len(commits),
                total_files_changed=total_files,
            )

            return commits
        except Exception as e:
            self.metrics.record_error("collection", str(e))
            raise

    def _analyze_diffs(self) -> list:
        try:
            all_hunks = []
            bench_dir = Path("benchmark_repos")

            for commit in self.commits:
                repo_path = None
                if self.config.include_benchmark and bench_dir.exists():
                    for rd in bench_dir.iterdir():
                        if rd.is_dir() and rd.name == commit.repo:
                            repo_path = rd
                            break
                hunks = self.diff_analyzer.analyze_commit(commit, repo_path=repo_path)
                all_hunks.extend(hunks)

            # Deduplicate hunks by file + line
            seen = set()
            unique = []
            for h in all_hunks:
                key = (h.file_path, h.start_line_old, h.start_line_new)
                if key not in seen:
                    seen.add(key)
                    unique.append(h)

            # Record analysis metrics
            categories = [h.category.value for h in unique]
            self.metrics.record_analysis_metrics(
                hunks_analyzed=len(unique),
                hunks_with_vulnerabilities=len([h for h in unique if h.category != VulnCategory.OTHER]),
                categories_detected=categories,
            )

            return unique
        except Exception as e:
            self.metrics.record_error("analysis", str(e))
            raise

    def _extract_patterns(self) -> list[MinedPattern]:
        try:
            patterns = self.pattern_extractor.extract(self.hunks)

            # Record extraction metrics
            patterns_by_cat: dict[str, int] = {}
            patterns_by_lang: dict[str, int] = {}
            total_occurrences = 0

            for p in patterns:
                cat = p.category.value
                lang = p.language
                patterns_by_cat[cat] = patterns_by_cat.get(cat, 0) + 1
                patterns_by_lang[lang] = patterns_by_lang.get(lang, 0) + 1
                total_occurrences += p.source_count

            avg_occurrences = total_occurrences / len(patterns) if patterns else 0

            self.metrics.record_extraction_metrics(
                patterns_mined=len(patterns),
                patterns_by_category=patterns_by_cat,
                patterns_by_language=patterns_by_lang,
                avg_pattern_occurrences=avg_occurrences,
            )

            return patterns
        except Exception as e:
            self.metrics.record_error("extraction", str(e))
            raise

    def _generate_rules(self) -> list[TrainedDetector]:
        try:
            detectors = self.rule_generator.generate(self.patterns)

            # Record generation metrics
            detectors_by_cat: dict[str, int] = {}
            total_patterns = 0

            for d in detectors:
                cat = d.category.value
                detectors_by_cat[cat] = detectors_by_cat.get(cat, 0) + 1
                total_patterns += len(d.patterns)

            avg_patterns = total_patterns / len(detectors) if detectors else 0

            self.metrics.record_generation_metrics(
                detectors_generated=len(detectors),
                detectors_by_category=detectors_by_cat,
                avg_patterns_per_detector=avg_patterns,
            )

            return detectors
        except Exception as e:
            self.metrics.record_error("generation", str(e))
            raise

    def _validate(self) -> dict:
        try:
            bench_repos = []
            bench_dir = Path("benchmark_repos")
            if bench_dir.exists():
                bench_repos = [d for d in bench_dir.iterdir() if d.is_dir() and not d.name.startswith(".")]

            validation = self.validator.validate(self.patterns, bench_repos)

            # Record validation metrics
            self.metrics.record_validation_metrics(
                total_patterns=validation.get("total_patterns", 0),
                true_positives=validation.get("total_tp", 0),
                false_positives=validation.get("total_fp", 0),
                category_metrics=validation.get("category_metrics", {}),
            )

            return validation
        except Exception as e:
            self.metrics.record_error("validation", str(e))
            raise

    def _save_outputs(self) -> Path:
        output_dir = Path(self.config.output_dir)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        run_dir = output_dir / f"train_{timestamp}"
        run_dir.mkdir(parents=True, exist_ok=True)

        # Save detectors
        saved = self.rule_generator.save_detectors(run_dir)
        console.print(f"  [dim]Saved detectors to: {run_dir / 'trained_detectors.py'}[/dim]")

        # Also copy to user config dir so SecurityAnalyzer auto-loads them
        try:
            user_trained = Path.home() / ".config" / "codesentinel" / "trained"
            user_trained.mkdir(parents=True, exist_ok=True)
            user_path = user_trained / "trained_detectors.py"
            src_path = run_dir / "trained_detectors.py"
            if src_path.exists():
                user_path.write_text(src_path.read_text(encoding="utf-8"), encoding="utf-8")
                console.print(f"  [dim]Copied to: {user_path} (auto-loaded on scan)[/dim]")
        except Exception:
            pass

        # Save report
        report = {
            "config": self.config.model_dump(),
            "summary": {
                "commits_collected": len(self.commits),
                "hunks_analyzed": len(self.hunks),
                "patterns_mined": len(self.patterns),
                "detectors_generated": len(self.detectors),
            },
            "patterns": [
                {
                    "category": p.category.value,
                    "language": p.language,
                    "regex": p.regex_pattern,
                    "severity": p.severity,
                    "samples": p.source_count,
                    "match_rate": p.match_rate,
                    "fp_rate": p.false_positive_rate,
                    "description": p.description,
                }
                for p in self.patterns
            ],
        }

        report_path = run_dir / "training_report.json"
        report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        console.print(f"  [dim]Report saved to: {report_path}[/dim]")

        # Save comprehensive metrics
        metrics_path = self.metrics.save(run_dir)
        console.print(f"  [dim]Metrics saved to: {metrics_path}[/dim]")

        # Print metrics summary
        if self.config.enable_progress:
            self.metrics.print_summary()

        # Save checkpoint so subsequent --resume runs skip already-processed repos
        if self.checkpoint:
            self.checkpoint.save()
            console.print(f"  [dim]Checkpoint saved to: {self.checkpoint.checkpoint_path}[/dim]")

        return run_dir

    def _print_summary(self) -> None:
        self.pattern_extractor.print_summary()
        self.rule_generator.print_results()

        console.print()
        console.print(Panel.fit(
            "[bold green]Training Complete[/bold green]\n"
            f"Commits collected: {len(self.commits)}\n"
            f"Diff hunks parsed: {len(self.hunks)}\n"
            f"Patterns mined:    {len(self.patterns)}\n"
            f"Detectors generated: {len(self.detectors)}\n"
            f"Output: {self.config.output_dir}",
            border_style="green",
        ))

    def _save_intermediate(self, name: str, data: list) -> None:
        """Save intermediate results for debugging and resumption."""
        output_dir = Path(self.config.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = output_dir / f"intermediate_{name}_{timestamp}.json"
        try:
            serializable = [d.model_dump() if hasattr(d, 'model_dump') else d for d in data]
            filepath.write_text(json.dumps(serializable, indent=2, default=str), encoding="utf-8")
            console.print(f"  [dim]Saved intermediate {name}: {filepath}[/dim]")
        except Exception as e:
            logger.debug("Failed to save intermediate %s: %s", name, e)
