from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from codesentinel.models.config import Config, ScanConfig
from codesentinel.models.finding import Severity
from codesentinel.models.report import Report, SeverityDistribution
from codesentinel.reporters.html_reporter import HTMLReporter
from codesentinel.reporters.json_reporter import JSONReporter
from codesentinel.reporters.markdown_reporter import MarkdownReporter
from codesentinel.reporters.metrics_reporter import MetricsReporter
from codesentinel.reporters.sarif_reporter import SARIFReporter
from codesentinel.reporters.debug_reporter import render_debug_report
from codesentinel.scanners.git_diff import is_git_repo
from codesentinel.fix.engine import FixEngine
from codesentinel.scanners.scanner import Scanner
from codesentinel.utils.logger import logger

console = Console()

SEVERITY_CHOICES = ["critical", "high", "medium", "low", "informational"]

EXTENSION_LANG_CACHE: dict[str, str] = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".rs": "rust",
    ".cs": "csharp",
    ".php": "php", ".phtml": "php",
    ".rb": "ruby", ".erb": "ruby",
    ".kt": "kotlin", ".kts": "kotlin",
    ".swift": "swift",
    ".scala": "scala",
    ".sql": "sql",
    ".r": "r", ".R": "r",
    ".lua": "lua",
    ".pl": "perl", ".pm": "perl",
    ".c": "c",
    ".cpp": "cpp", ".cxx": "cpp", ".cc": "cpp",
    ".dart": "dart",
    ".ex": "elixir",
    ".hs": "haskell",
    ".cr": "crystal",
    ".zig": "zig",
}


def _detect_finding_language(file_path: str, language_stats: dict[str, int]) -> str:
    ext = Path(file_path).suffix.lower()
    return EXTENSION_LANG_CACHE.get(ext, "unknown")


def _list_git_branches(repo_path: Path) -> list[str]:
    try:
        result = subprocess.run(
            ["git", "branch", "--format=%(refname:short)"],
            cwd=repo_path,
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0:
            return [b.strip() for b in result.stdout.splitlines() if b.strip()]
    except Exception:
        pass
    return []


def _git_commit(repo_path: Path, n_fixed: int) -> None:
    try:
        subprocess.run(["git", "add", "-A"], cwd=repo_path, capture_output=True, timeout=10)
        result = subprocess.run(
            ["git", "commit", "-m", f"codesentinel: auto-fix {n_fixed} findings"],
            cwd=repo_path,
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            console.print(f"[dim]  Committed {n_fixed} fixes to git[/dim]")
        elif "nothing to commit" in result.stderr or "nothing to commit" in result.stdout:
            console.print("[dim]  No changes to commit[/dim]")
        else:
            logger.debug("git commit: %s", result.stderr)
    except Exception as e:
        logger.debug("git commit failed: %s", e)


def _prompt_diff_mode(config: ScanConfig) -> None:
    repo_path = config.path.resolve()
    if not is_git_repo(repo_path):
        return

    console.print("\n[bold]Git Diff Mode[/bold]")
    console.print(
        "  Scan only files that have changed since a specific branch or commit.\n"
        "  Useful for CI/CD checks or quick reviews before pushing.\n"
    )
    console.print("  [dim]What is HEAD?[/dim]")
    console.print(
        "  [dim]  HEAD is your current checkout. Diffing against HEAD means[/dim]\n"
        "  [dim]  scanning only unstaged/staged changes (files modified but not[/dim]\n"
        "  [dim]  yet committed). For PR checks, use 'main' or 'master' instead.[/dim]\n"
    )

    branches = _list_git_branches(repo_path)
    if branches:
        console.print("  [dim]Available branches:[/dim]")
        for b in branches:
            marker = " [green](current)[/green]" if b == "HEAD" else ""
            console.print(f"    [cyan]{b}[/cyan]{marker}")

    use_diff = Prompt.ask(
        "  Enable diff mode? Only changed files will be scanned",
        default="n",
        choices=["y", "n"],
    )
    if use_diff != "y":
        return

    config.diff = True
    branch = Prompt.ask(
        "  Diff against branch/commit",
        default="HEAD",
    )
    config.diff_branch = branch
    console.print(f"  [dim]â†’ Scanning files changed since [cyan]{branch}[/cyan][/dim]\n")


def _prompt_severity() -> str:
    """Interactive severity picker with color-coded options."""
    console.print("\n[bold]Filter findings by minimum severity:[/bold]")
    console.print("  [red]1[/red]  Critical â€” only critical issues")
    console.print("  [orange1]2[/orange1]  High       â€” critical + high")
    console.print("  [blue]3[/blue]  Medium     â€” critical + high + medium")
    console.print("  [green]4[/green]  Low        â€” everything (default)")
    console.print("  [dim]5[/dim]  Informational â€” all findings including info")
    choice = Prompt.ask("  Choose severity", default="4", choices=["1", "2", "3", "4", "5"])
    return SEVERITY_CHOICES[int(choice) - 1]

AI_PROVIDER_CHOICES = ["none", "ollama", "openai", "anthropic", "custom"]


def _prompt_ai_provider(config: ScanConfig) -> None:
    """Interactive AI provider picker for fix mode."""
    console.print("\n[bold]AI Fix Provider[/bold]")
    console.print("  Choose an AI provider to generate fixes, or 'None' for template-only fixes.\n")
    console.print("  [dim]1[/dim]  None       - template fixes only (no AI)")
    console.print("  [dim]2[/dim]  Ollama     - free, local (requires ollama running)")
    console.print("  [dim]3[/dim]  OpenAI     - cloud (requires API key)")
    console.print("  [dim]4[/dim]  Anthropic  - cloud (requires API key)")
    console.print("  [dim]5[/dim]  Custom     - any OpenAI-compatible endpoint\n")
    choice = Prompt.ask("  Choose provider", default="1", choices=["1", "2", "3", "4", "5"])
    selected = AI_PROVIDER_CHOICES[int(choice) - 1]

    if selected == "none":
        config.ai_provider = ""
        console.print("  [dim]\u2192 Using template fixes only[/dim]\n")
        return

    config.ai_provider = selected
    console.print(f"  [dim]\u2192 Provider: [cyan]{selected}[/cyan][/dim]")

    if selected == "ollama":
        model = Prompt.ask("  Model", default="codellama:7b")
        config.ai_model = model
        host = Prompt.ask("  Host", default="http://localhost:11434")
        config.ai_base_url = host
    elif selected == "openai":
        model = Prompt.ask("  Model", default="gpt-4o")
        config.ai_model = model
        key = Prompt.ask("  API Key (or set OPENAI_API_KEY env var)")
        config.ai_api_key = key
    elif selected == "anthropic":
        model = Prompt.ask("  Model", default="claude-sonnet-4-20250514")
        config.ai_model = model
        key = Prompt.ask("  API Key (or set ANTHROPIC_API_KEY env var)")
        config.ai_api_key = key
    elif selected == "custom":
        model = Prompt.ask("  Model", default="mistral")
        config.ai_model = model
        base_url = Prompt.ask("  Base URL", default="http://localhost:8000/v1")
        config.ai_base_url = base_url
        key = Prompt.ask("  API Key (or set CUSTOM_API_KEY env var, leave blank if none)", default="")
        config.ai_api_key = key

    console.print()

def _generate_reports_with_progress(
    report: Report,
    output_dir: Path,
    html_output: bool = False,
    json_output_print: bool = False,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    reporters_to_run: list[tuple[str, object, str]] = [
        ("JSON", JSONReporter(report, output_dir), "findings.json"),
        ("Markdown", MarkdownReporter(report, output_dir), "vulnerabilities.md"),
        ("CSV", MetricsReporter(report, output_dir), "metrics.csv"),
        ("SARIF", SARIFReporter(report, output_dir), "results.sarif"),
    ]
    if html_output:
        reporters_to_run.append(("HTML", HTMLReporter(report, output_dir), "summary.html"))

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    ) as progress:
        task = progress.add_task("Generating reports...", total=len(reporters_to_run))
        for name, reporter, filename in reporters_to_run:
            progress.update(task, description=f"Generating {name} report...")
            path = reporter.generate()
            progress.advance(task)

    for _, _, filename in reporters_to_run:
        console.print(f"  [green]{filename}:[/green] {output_dir / filename}")

    if json_output_print:
        console.print_json(json.dumps(report.to_dict(), default=str))


def scan_command(config: ScanConfig) -> None:
    app_config = Config.load(profile_name=config.profile)
    if not config.debug and app_config.debug:
        config.debug = True

    # Merge skip_categories from config file into ScanConfig if CLI didn't specify
    if not config.skip_categories and app_config.skip_categories:
        config.skip_categories = app_config.skip_categories

    # Merge exclude list from config file into ScanConfig if CLI didn't specify
    if not config.exclude and app_config.exclude:
        config.exclude = app_config.exclude

    if config.verbose:
        mode_str = "[bold yellow]ARCHITECTURE ONLY[/bold yellow]" if config.arch_only else "[bold cyan]FULL[/bold cyan]"
        console.print(Panel.fit(
            f"[bold cyan]CodeSentinel Scan[/bold cyan] ({mode_str})\n"
            f"Path: {config.path}\n"
            f"Threads: {config.threads}\n"
            f"Incremental: {config.incremental}\n"
            f"Strict mode: {config.strict}\n"
            f"Diff mode: {config.diff}\n"
            f"Auto-fix: {config.fix}\n"
            f"Interactive: {config.interactive}",
            border_style="cyan",
        ))

    # Prompt for diff mode first (if git repo)
    if not config.strict and not config.json_output:
        _prompt_diff_mode(config)

    # Prompt for severity if not explicitly set via CLI
    if not config.strict and not config.json_output and config.severity is None and sys.stdin.isatty():
        config.severity = _prompt_severity()
    elif config.severity is None:
        config.severity = "high" if config.strict else "low"

    from codesentinel.cache.cache import ScanCache
    cache = ScanCache(Path(app_config.cache_dir))

    # Try loading from cache (skip for strict / incremental / diff / force-rescan)
    can_use_cache = not (config.strict or config.incremental or config.diff or config.force_rescan)
    cached_report: Optional[Report] = None
    if can_use_cache:
        try:
            cached_data = cache.load_report()
            if cached_data:
                cached_report = Report(**cached_data)
                logger.info(
                    "Using cached scan results (%d findings from %s)",
                    len(cached_report.findings),
                    cached_data.get("summary", {}).get("scan_id", "?"),
                )
        except Exception as e:
            logger.debug("Cache load failed: %s", e)

    if cached_report is not None:
        report = cached_report
        console.print("[dim]Loaded from cache (use --force-rescan for a fresh scan)[/dim]")
    else:
        scanner = Scanner(config, app_config)
        report = scanner.scan()
        if can_use_cache:
            try:
                cache.save_report(report.to_dict())
            except Exception as e:
                logger.debug("Cache save failed: %s", e)

    cache.close()

    # Filter findings by severity threshold (with per-language overrides)
    severity_map = {
        "critical": [Severity.CRITICAL],
        "high": [Severity.CRITICAL, Severity.HIGH],
        "medium": [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM],
        "low": [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW],
        "informational": [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO],
    }
    base_allowed = severity_map.get(config.severity, severity_map["low"])
    filtered = []
    for f in report.findings:
        lang = _detect_finding_language(f.file, report.summary.languages)
        lang_sev = app_config.get_lang_severity(lang) if hasattr(app_config, "get_lang_severity") else None
        allowed = severity_map.get(lang_sev, base_allowed)
        if f.severity in allowed:
            filtered.append(f)
    report.findings = filtered
    report.summary.total_findings = len(report.findings)

    # Filter findings by category (skip noise categories)
    if config.skip_categories:
        categories_to_skip = set(config.skip_categories)
        report.findings = [f for f in report.findings if f.category.value not in categories_to_skip]
        report.summary.total_findings = len(report.findings)

    # Recompute severity distribution after filtering
    dist = SeverityDistribution()
    for f in report.findings:
        if f.severity == Severity.CRITICAL:
            dist.critical += 1
        elif f.severity == Severity.HIGH:
            dist.high += 1
        elif f.severity == Severity.MEDIUM:
            dist.medium += 1
        elif f.severity == Severity.LOW:
            dist.low += 1
        elif f.severity == Severity.INFO:
            dist.informational += 1
    report.summary.severity_distribution = dist

    # Debug mode — show root cause analysis instead of normal output
    if config.debug:
        render_debug_report(report.findings, config.path, full_debug=config.full_debug)
        return

    # Prompt for AI provider if fix mode is on but no provider specified
    if config.fix and not config.ai_provider and not config.strict and not config.json_output:
        _prompt_ai_provider(config)

    # Auto-apply fixes if requested
    fixable_count = 0
    if config.fix:
        scanner = Scanner(config, app_config)
        from codesentinel.models.finding import Category
        fixable_count = len([f for f in report.findings if f.category.value in {
            "security", "secrets", "quality", "dependency", "architecture", "performance", "best_practice",
        }])
        fixed = scanner.fix(report.findings)
        if fixed:
            console.print(f"[green]Fixed {len(fixed)} / {fixable_count} findings[/green]")
            # Bug 9: merge fixed findings back into report so output reflects fixed state
            fixed_ids = {f.id for f in fixed}
            report.findings = [f for f in report.findings if f.id not in fixed_ids]
            report.summary.total_findings = len(report.findings)
            if not config.no_commit:
                _git_commit(config.path.resolve(), len(fixed))
        else:
            console.print(f"[yellow]Fixed 0 / {fixable_count} findings[/yellow]")

    # Interactive fix mode after scan
    if config.interactive and not config.fix:
        scanner = Scanner(config, app_config)
        fixable_count = len([f for f in report.findings if f.category.value in {
            "security", "secrets", "quality", "dependency", "architecture", "performance", "best_practice",
        }])
        fixed = scanner.fix(report.findings)
        if fixed:
            console.print(f"[green]Fixed {len(fixed)} / {fixable_count} findings[/green]")
            if not config.no_commit:
                _git_commit(config.path.resolve(), len(fixed))
        else:
            console.print(f"[yellow]Fixed 0 / {fixable_count} findings[/yellow]")

    display_results(report)

    if config.fix or config.interactive:
        fixable = [f for f in report.findings if f.fix_code]
        if fixable:
            console.print(f"[green]Fixes available for {len(fixable)} findings[/green]")

    if config.report_dir:
        output_dir = Path(config.report_dir)
    else:
        safe_name = config.path.resolve().name or "default"
        temp_dir = Path(os.environ.get("TMP", os.environ.get("TEMP", "/tmp")))
        try:
            if config.path.resolve().parent == temp_dir.resolve():
                safe_name = "scan"
        except (OSError, PermissionError):
            pass
        output_dir = Path(app_config.report_dir) / safe_name
    _generate_reports_with_progress(
        report,
        output_dir,
        html_output=True,
        json_output_print=config.json_output,
    )

    print_remediation_summary(report)


def display_results(report: Report) -> None:
    s = report.summary
    console.print()

    grid = Table.grid(padding=1)
    grid.add_column(justify="center")
    grid.add_column(justify="center")
    grid.add_column(justify="center")
    grid.add_column(justify="center")
    grid.add_column(justify="center")
    grid.add_column(justify="center")
    grid.add_row(
        f"Files: {s.files_scanned}",
        f"[red]Critical: {s.severity_distribution.critical}[/red]",
        f"[orange1]High: {s.severity_distribution.high}[/orange1]",
        f"[blue]Medium: {s.severity_distribution.medium}[/blue]",
        f"[green]Low: {s.severity_distribution.low}[/green]",
        f"[dim]Info: {s.severity_distribution.informational}[/dim]",
    )
    console.print(Panel(grid, title="[bold]Scan Complete[/bold]", border_style="green"))

    if report.findings:
        table = Table(title="Top Findings", show_header=True)
        table.add_column("Severity", style="bold")
        table.add_column("Title")
        table.add_column("File")
        table.add_column("Line")
        table.add_column("Confidence")

        ordered = sorted(report.findings, key=lambda f: f.severity_score, reverse=True)[:15]
        for f in ordered:
            sev_style = {
                Severity.CRITICAL: "red",
                Severity.HIGH: "orange1",
                Severity.MEDIUM: "blue",
                Severity.LOW: "green",
                Severity.INFO: "dim",
            }.get(f.severity, "")
            table.add_row(
                f"[{sev_style}]{f.severity.value}[/{sev_style}]",
                f.title[:60],
                f.file,
                str(f.line) if f.line else "-",
                f.confidence.value,
            )
        console.print(table)


def print_remediation_summary(report: Report) -> None:
    critical = report.summary.severity_distribution.critical
    high = report.summary.severity_distribution.high

    if critical > 0 or high > 0:
        console.print(Panel.fit(
            "[bold red]Recommended Actions[/bold red]\n"
            f"1. Fix {critical} critical and {high} high severity issues first\n"
            "2. Review file hotspots for problematic modules\n"
            "3. Update vulnerable dependencies\n"
            "4. Remove hardcoded secrets\n"
            "5. Run 'codesentinel watch' for continuous monitoring",
            border_style="red",
        ))


def report_command(report_dir: Path, json_output: bool) -> None:
    findings_path = report_dir / "findings.json"
    if not findings_path.exists():
        console.print("[red]No previous scan data found. Run 'codesentinel scan' first.[/red]")
        return

    with findings_path.open() as f:
        data = json.load(f)

    if json_output:
        console.print_json(json.dumps(data, default=str))
    else:
        console.print("[yellow]Report data loaded from previous scan[/yellow]")
        console.print(f"  Total findings: {data.get('summary', {}).get('total_findings', 0)}")


def watch_command(path: Path, interval: int) -> None:
    import time as time_module

    console.print(f"[cyan]Watching {path} every {interval}s... Press Ctrl+C to stop[/cyan]")

    try:
        while True:
            config = ScanConfig(path=path, incremental=True)
            scanner = Scanner(config)
            report = scanner.scan()
            console.print(f"[dim]Scan complete: {len(report.findings)} findings[/dim]")
            time_module.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n[yellow]Watch stopped[/yellow]")


def baseline_command(path: Path, output: Path) -> None:
    config = ScanConfig(path=path)
    scanner = Scanner(config)
    report = scanner.scan()

    with output.open("w") as f:
        json.dump(report.to_dict(), f, indent=2, default=str)

    console.print(f"[green]Baseline saved to {output}[/green]")


def export_command(format: str, report_dir: Path) -> None:
    findings_path = report_dir / "findings.json"
    if not findings_path.exists():
        console.print("[red]No previous scan data found.[/red]")
        return

    with findings_path.open() as f:
        data = json.load(f)

    report = Report(**data)

    reporters = {
        "json": JSONReporter,
        "html": HTMLReporter,
        "markdown": MarkdownReporter,
        "csv": MetricsReporter,
        "sarif": SARIFReporter,
    }

    if format.lower() not in reporters:
        console.print(f"[red]Unsupported format: {format}. Use: {', '.join(reporters.keys())}[/red]")
        return

    reporter = reporters[format.lower()](report, report_dir)
    path = reporter.generate()
    console.print(f"[green]Exported {format} report to {path}[/green]")


def manifest_command(manifest_path: Path) -> None:
    """Scan multiple repositories listed in a manifest file.

    Format (each line):
      /path/to/repo            # uses default config
      /path/to/repo:profile    # uses named profile
      # comment lines ignored
      ; also comment lines
    """
    if not manifest_path.exists():
        console.print(f"[red]Manifest file not found: {manifest_path}[/red]")
        return

    entries = manifest_path.read_text(encoding="utf-8").splitlines()
    repos: list[tuple[Path, str]] = []
    for line in entries:
        line = line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if ":" in line and not line.startswith("/") and not line.startswith("."):
            path_part, profile_part = line.rsplit(":", 1)
            repos.append((Path(path_part.strip()), profile_part.strip()))
        else:
            repos.append((Path(line), ""))

    if not repos:
        console.print("[yellow]No valid entries found in manifest[/yellow]")
        return

    console.print(f"[cyan]Scanning {len(repos)} repositories from manifest...[/cyan]")
    all_reports: list[dict] = []
    total_findings = 0

    for i, (repo_path, profile_name) in enumerate(repos, 1):
        if not repo_path.exists():
            console.print(f"  [red][{i}/{len(repos)}] Skipping (not found): {repo_path}[/red]")
            continue

        console.print(f"\n[bold][{i}/{len(repos)}] Scanning: {repo_path}[/bold]" + (f" (profile: {profile_name})" if profile_name else ""))
        try:
            scan_config = ScanConfig(
                path=repo_path.resolve(),
                profile=profile_name,
            )
            scanner = Scanner(scan_config, Config.load(profile_name=profile_name))
            report = scanner.scan()

            count = len(report.findings)
            total_findings += count
            all_reports.append({
                "path": str(repo_path),
                "profile": profile_name,
                "summary": report.summary.to_dict() if hasattr(report.summary, "to_dict") else report.summary.model_dump(),
                "findings_count": count,
                "languages": report.summary.languages,
            })
            console.print(f"  [green]Done — {count} findings ({report.summary.severity_distribution.critical} critical, {report.summary.severity_distribution.high} high)[/green]")
        except Exception as e:
            console.print(f"  [red]Failed: {e}[/red]")
            logger.debug("Manifest scan failed for %s: %s", repo_path, e)

    # Write aggregate report
    aggregate_dir = Path("reports/manifest")
    aggregate_dir.mkdir(parents=True, exist_ok=True)
    agg_path = aggregate_dir / "aggregate.json"
    import json
    agg_data = {
        "repos_scanned": len(all_reports),
        "total_findings": total_findings,
        "reports": all_reports,
    }
    agg_path.write_text(json.dumps(agg_data, indent=2, default=str), encoding="utf-8")

    console.print(f"\n[bold green]Manifest scan complete[/bold green]")
    console.print(f"  Repos scanned: {len(all_reports)}")
    console.print(f"  Total findings: {total_findings}")
    console.print(f"  Aggregate report: {agg_path}")


def init_cicd_command(platform: str) -> None:
    """Generate CI/CD configuration files for automated scanning."""
    import shutil
    from codesentinel import templates as template_pkg

    template_dir = Path(template_pkg.__file__).parent

    platform_map = {
        "github": {
            "dir": Path.cwd() / ".github" / "workflows",
            "files": ["github-scan.yml", "github-scan-pr.yml"],
        },
        "gitlab": {
            "dir": Path.cwd(),
            "files": ["gitlab-ci.yml"],
        },
        "azure-devops": {
            "dir": Path.cwd(),
            "files": ["azure-devops.yml"],
        },
        "jenkins": {
            "dir": Path.cwd(),
            "files": ["jenkinsfile"],
        },
    }

    if platform not in platform_map:
        console.print(f"[red]Unknown platform: {platform}. Supported: {', '.join(platform_map.keys())}[/red]")
        return

    entry = platform_map[platform]
    target = entry["dir"]
    target.mkdir(parents=True, exist_ok=True)

    for name in entry["files"]:
        src = template_dir / name
        dst = target / name
        if dst.exists():
            console.print(f"[yellow]Skipped (already exists): {dst}[/yellow]")
        else:
            shutil.copy2(src, dst)
            console.print(f"[green]Created: {dst}[/green]")


def train_command(config) -> None:
    """Run the training pipeline to mine security patterns from GitHub repos."""
    from codesentinel.training.trainer import Trainer
    trainer = Trainer(config)
    results = trainer.run()

    console.print(f"\n[bold green]Training complete![/bold green]")
    console.print(f"  Commits collected:    {results['commits_collected']}")
    console.print(f"  Patterns mined:       {results['patterns_mined']}")
    console.print(f"  Detectors generated:  {results['detectors_generated']}")
    console.print(f"  Validation match rate: {results.get('validation', {}).get('overall_match_rate', 'N/A')}%")
    console.print(f"  Output:               {results['output_dir']}")


def train_project_command(
    project_path: Path,
    profile_name: str = "",
) -> None:
    """Interactive project training: label findings and generate a suppression profile."""
    from codesentinel.training.project_trainer import ProjectTrainer
    trainer = ProjectTrainer(project_path, profile_name=profile_name)
    trainer.run()


def _get_template_dir() -> Path:
    d = Path.home() / ".config" / "codesentinel" / "templates"
    d.mkdir(parents=True, exist_ok=True)
    return d


def template_list_command() -> None:
    """List installed templates and which built-ins they override."""
    template_dir = _get_template_dir()
    installed = sorted(template_dir.glob("*.py"))
    engine = FixEngine()
    builtin_count = len(engine.TEMPLATES)

    console.print()
    console.print("[bold]Template Status[/bold]")
    console.print(f"  [dim]Built-in templates:[/dim] {builtin_count}")

    if not installed:
        console.print(f"  [dim]External templates:[/dim] 0")
        console.print(f"\n  Template directory: [green]{template_dir}[/green]")
        return

    console.print(f"  [dim]External templates:[/dim] {len(installed)}")
    console.print()
    for f in installed:
        try:
            source = f.read_text(encoding="utf-8")
            overridden = []
            for line in source.splitlines():
                m = re.search(r'^\s*"(.+?)"\s*:', line)
                if m:
                    overridden.append(m.group(1))
            overridden_str = ", ".join(overridden[:5])
            if len(overridden) > 5:
                overridden_str += f" +{len(overridden) - 5} more"
            console.print(f"  [cyan]{f.stem}[/cyan]")
            if overridden:
                console.print(f"    Overrides: {overridden_str}")
        except Exception:
            console.print(f"  [cyan]{f.stem}[/cyan] [red](unreadable)[/red]")


def template_show_command(name: str) -> None:
    """Show the content of a template file."""
    template_dir = _get_template_dir()
    stem = name[:-3] if name.endswith(".py") else name
    f = template_dir / f"{stem}.py"
    if not f.exists():
        console.print(f"[red]Template '{stem}' not found in {template_dir}[/red]")
        return
    try:
        content = f.read_text(encoding="utf-8")
        console.print(f"[bold]{f.name}[/bold]")
        console.print(content)
    except Exception as e:
        console.print(f"[red]Cannot read template: {e}[/red]")


def template_remove_command(name: str) -> None:
    """Remove a template file."""
    template_dir = _get_template_dir()
    stem = name[:-3] if name.endswith(".py") else name
    f = template_dir / f"{stem}.py"
    if not f.exists():
        console.print(f"[red]Template '{stem}' not found[/red]")
        return
    try:
        f.unlink()
        console.print(f"[green]Removed {f.name}[/green]")
    except Exception as e:
        console.print(f"[red]Failed to remove: {e}[/red]")


def template_update_command() -> None:
    """Show instructions for creating custom templates."""
    template_dir = _get_template_dir()
    console.print()
    console.print("[bold]Custom Templates[/bold]")
    console.print(f"  Create Python files in: [green]{template_dir}[/green]")
    console.print()
    console.print("  Each file should export an [bold]OVERRIDES[/bold] dict:")
    console.print()
    console.print('    [dim]# my_fixes.py[/dim]')
    console.print('    [dim]def fix_ssrf(finding, code_lines):[/dim]')
    console.print('    [dim]    line = code_lines[finding.line - 1][/dim]')
    console.print('    [dim]    indent = len(line) - len(line.lstrip())[/dim]')
    console.print('    [dim]    spaces = " " * indent[/dim]')
    console.print('    [dim]    return f"{spaces}# validated: {line.strip()}"[/dim]')
    console.print()
    console.print("    [bold]OVERRIDES[/bold] = {")
    console.print('        [dim]"Server-Side Request Forgery (SSRF)": fix_ssrf,[/dim]')
    console.print("    [bold]}[/bold]")
    console.print()
    console.print("  [bold]Rules:[/bold]")
    console.print("  - Function must accept 2 args: [cyan]finding[/cyan], [cyan]code_lines[/cyan]")
    console.print("  - Return a [cyan]str[/cyan] to replace the finding's line, or [cyan]None[/cyan] to skip")
    console.print("  - Title key must match the finding title [bold]exactly[/bold]")
    console.print("  - External templates override built-ins of the same title")

