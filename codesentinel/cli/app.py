from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from codesentinel.cli.commands import scan_command, report_command, watch_command, baseline_command, export_command, manifest_command, train_command, train_project_command, template_list_command, template_update_command, template_show_command, template_remove_command
from codesentinel.models.config import Config, ScanConfig
from codesentinel.opik_integration import instrument_core, setup_opik
from codesentinel.utils.logger import logger, setup_logging

console = Console()
app = typer.Typer(
    name="codesentinel",
    help="Local-first autonomous codebase auditor for vibe-coded repositories",
    add_completion=False,
    rich_markup_mode="rich",
)


@app.callback()
def main_callback(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose output"),
) -> None:
    if verbose:
        setup_logging(level=10)

    if setup_opik():
        instrument_core()


@app.command("scan")
def scan(
    path: str = typer.Argument(".", help="Repository path to scan"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    html_output: bool = typer.Option(False, "--html", help="Generate HTML report"),
    strict: bool = typer.Option(False, "--strict", help="Only report CRITICAL and HIGH findings"),
    incremental: bool = typer.Option(False, "--incremental", help="Use incremental scanning"),
    fix: bool = typer.Option(False, "--fix", help="Auto-apply fixes"),
    diff: bool = typer.Option(False, "--diff", help="Scan only changed files in git diff"),
    branch: str = typer.Option("HEAD", "--branch", "-b", help="Git branch to diff against"),
    interactive: bool = typer.Option(False, "--interactive", "-i", help="Interactive fix mode"),
    exclude: Optional[list[str]] = typer.Option(None, "--exclude", "-e", help="Exclude directories"),
    severity: Optional[str] = typer.Option(None, "--severity", "-s", help="Minimum severity to report"),
    threads: int = typer.Option(4, "--threads", "-t", help="Number of threads"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
    ai_provider: str = typer.Option("", "--ai-provider", help="AI provider for fixes (ollama, openai, anthropic, custom)"),
    ai_model: str = typer.Option("", "--ai-model", help="AI model name"),
    ai_api_key: str = typer.Option("", "--ai-api-key", help="AI API key"),
    ai_base_url: str = typer.Option("", "--ai-base-url", help="AI base URL (for custom/compatible providers)"),
    debug: bool = typer.Option(False, "--debug", help="Show root cause analysis for each finding"),
    full_debug: bool = typer.Option(False, "--full-debug", help="Show full details without truncation in debug mode"),
    force_rescan: bool = typer.Option(False, "--force-rescan", help="Force a fresh scan even if cached results exist"),
    cloud: str = typer.Option("", "--cloud", help="Cloud providers to scan (comma-separated: aws)"),
    report_dir: Optional[str] = typer.Option(None, "--report-dir", "-o", help="Output directory for reports (defaults to reports/<scanned-dir-name>)"),
    no_commit: bool = typer.Option(False, "--no-commit", help="Skip automatic git commit after fixes"),
    no_osv: bool = typer.Option(False, "--no-osv", help="Skip OSV.dev CVE database lookup"),
    ai_fast_model: str = typer.Option("", "--ai-fast-model", help="Fast AI model for low-severity fixes (e.g., gpt-4o-mini)"),
    ai_fast_provider: str = typer.Option("", "--ai-fast-provider", help="Fast AI provider for low-severity fixes"),
    profile: str = typer.Option("", "--profile", "-p", help="Configuration profile name from pyproject.toml [tool.codesentinel.profile.<name>]"),
    manifest: Optional[str] = typer.Option(None, "--manifest", "-m", help="Path to manifest file listing repos to scan (one per line, format: <path>[:<profile>])"),
    arch_only: bool = typer.Option(False, "--arch-only", "-A", help="Architecture-only mode: skip noisy lint/quality checks, focus on real vulnerabilities"),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Path to a baseline JSON file to suppress previously-known findings"),
) -> None:
    """Scan a repository for security and quality issues."""
    if manifest:
        from codesentinel.cli.commands import manifest_command
        manifest_command(Path(manifest))
        return

    cloud_providers = [p.strip() for p in cloud.split(",") if p.strip()] if cloud else []
    scan_config = ScanConfig(
        path=Path(path),
        exclude=exclude or [],
        severity=severity,
        threads=threads,
        incremental=incremental,
        json_output=json_output,
        html_output=html_output,
        strict=strict,
        verbose=verbose,
        fix=fix,
        diff=diff,
        diff_branch=branch,
        interactive=interactive,
        ai_provider=ai_provider,
        ai_model=ai_model,
        ai_api_key=ai_api_key,
        ai_base_url=ai_base_url,
        debug=debug,
        full_debug=full_debug,
        force_rescan=force_rescan,
        cloud_providers=cloud_providers,
        report_dir=report_dir,
        no_commit=no_commit,
        use_osv=not no_osv,
        ai_fast_provider=ai_fast_provider,
        ai_fast_model=ai_fast_model,
        profile=profile,
        arch_only=arch_only,
        baseline=Path(baseline) if baseline else None,
    )
    scan_command(scan_config)


@app.command("report")
def report(
    report_dir: str = typer.Option("reports", "--report-dir", "-o", help="Report directory"),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Generate reports from previous scan data."""
    report_command(Path(report_dir), json_output)


@app.command("watch")
def watch(
    path: str = typer.Argument(".", help="Repository path to watch"),
    interval: int = typer.Option(60, "--interval", "-i", help="Polling interval in seconds"),
) -> None:
    """Watch a repository for changes and re-scan."""
    watch_command(Path(path), interval)


@app.command("baseline")
def baseline(
    path: str = typer.Argument(".", help="Repository path"),
    output: str = typer.Option("codesentinel-baseline.json", "--output", "-o", help="Output file"),
) -> None:
    """Generate a baseline scan for future comparison."""
    baseline_command(Path(path), Path(output))


@app.command("export")
def export_cmd(
    format: str = typer.Argument("json", help="Export format (json, html, markdown, csv)"),
    report_dir: str = typer.Option("reports", "--report-dir", "-o", help="Report directory"),
) -> None:
    """Export findings in various formats."""
    export_command(format, Path(report_dir))


@app.command("export-sbom")
def export_sbom(
    report_dir: str = typer.Option("reports", "--report-dir", "-o", help="Report directory"),
) -> None:
    """Export an SBOM (CycloneDX) from the last scan."""
    from codesentinel.reporters.sbom_reporter import SbomReporter
    from codesentinel.models.report import Report
    import json

    findings_path = Path(report_dir) / "findings.json"
    if not findings_path.exists():
        console.print("[red]No previous scan data found. Run 'codesentinel scan' first.[/red]")
        return
    with findings_path.open() as f:
        data = json.load(f)
    report = Report(**data)
    reporter = SbomReporter(report, Path(report_dir))
    path = reporter.generate()
    console.print(f"[green]SBOM exported to {path}[/green]")


@app.command("fix")
def fix_cmd(
    path: str = typer.Argument(".", help="Repository path"),
    interactive: bool = typer.Option(False, "--interactive", "-i", help="Interactive fix mode"),
    report_dir: str = typer.Option("reports", "--report-dir", "-o", help="Report directory"),
    ai_provider: str = typer.Option("ollama", "--ai-provider", help="AI provider (ollama, openai, anthropic, custom)"),
    ai_model: str = typer.Option("", "--ai-model", help="AI model name"),
    ai_api_key: str = typer.Option("", "--ai-api-key", help="AI API key"),
    ai_base_url: str = typer.Option("", "--ai-base-url", help="AI base URL"),
) -> None:
    """Apply fixes from a previous scan results."""
    from codesentinel.models.finding import Finding
    from codesentinel.scanners.scanner import Scanner

    findings_path = Path(report_dir) / "findings.json"
    if not findings_path.exists():
        console.print("[red]No previous scan data found. Run 'codesentinel scan' first.[/red]")
        raise typer.Exit(1)

    with findings_path.open() as f:
        data = json.load(f)

    findings_data = data.get("findings", [])
    if not findings_data:
        console.print("[yellow]No findings to fix[/yellow]")
        return

    findings = [Finding(**fd) for fd in findings_data]
    scan_config = ScanConfig(
        path=Path(path),
        interactive=interactive,
        ai_provider=ai_provider,
        ai_model=ai_model,
        ai_api_key=ai_api_key,
        ai_base_url=ai_base_url,
    )
    app_config = Config.load()

    scanner = Scanner(scan_config, app_config)
    fixed = scanner.fix(findings)
    console.print(f"[green]Fixed {len(fixed)} / {len(findings)} findings[/green]")

    for f in fixed:
        console.print(f"  [green]âœ“[/green] {f.title} at {f.file}:{f.line}")


@app.command("serve")
def serve_cmd(
    host: str = typer.Option("127.0.0.1", "--host", help="Host to bind to"),
    port: int = typer.Option(8080, "--port", "-p", help="Port to listen on"),
    ssl_certfile: Optional[str] = typer.Option(None, "--ssl-cert", help="Path to SSL certificate file (enables HTTPS)"),
    ssl_keyfile: Optional[str] = typer.Option(None, "--ssl-key", help="Path to SSL key file"),
) -> None:
    """Start the CodeSentinel web dashboard."""
    from codesentinel.server.app import serve
    proto = "https" if ssl_certfile else "http"
    console.print(f"[cyan]Starting CodeSentinel dashboard at {proto}://{host}:{port}[/cyan]")
    serve(host=host, port=port, ssl_certfile=ssl_certfile, ssl_keyfile=ssl_keyfile)


@app.command("init")
def init_cmd(
    path: str = typer.Argument(".", help="Project directory to configure"),
) -> None:
    """Run the interactive setup wizard."""
    from codesentinel.cli.setup import setup_wizard
    setup_wizard(Path(path))


@app.command("clear-cache")
def clear_cache() -> None:
    """Clear the scan cache."""
    from codesentinel.cache.cache import ScanCache
    config = Config.load()
    cache = ScanCache(Path(config.cache_dir))
    cache.clear()
    cache.close()
    console.print("[green]Cache cleared successfully[/green]")


@app.command("train")
def train_cmd(
    max_repos: int = typer.Option(10, "--max-repos", "-r", help="Maximum repos to scan"),
    max_commits: int = typer.Option(30, "--max-commits", "-c", help="Max commits per repo"),
    min_occurrences: int = typer.Option(2, "--min-occurrences", "-m", help="Min pattern occurrences to generate rule"),
    languages: str = typer.Option("python,javascript,typescript,go,java", "--languages", "-l", help="Languages to train on"),
    output: str = typer.Option("training_output", "--output", "-o", help="Output directory"),
    include_benchmark: bool = typer.Option(True, "--benchmark/--no-benchmark", help="Include local benchmark repos"),
    github_token: str = typer.Option("", "--github-token", help="GitHub API token"),
    resume: bool = typer.Option(False, "--resume", help="Resume from last checkpoint, skip processed repos"),
) -> None:
    """Train CodeSentinel on real-world vulnerability patterns from GitHub."""
    from codesentinel.training.models import TrainingConfig
    config = TrainingConfig(
        max_repos=max_repos,
        max_commits_per_repo=max_commits,
        min_pattern_occurrences=min_occurrences,
        languages=[l.strip() for l in languages.split(",")],
        output_dir=output,
        include_benchmark=include_benchmark,
        github_token=github_token,
        resume=resume,
    )
    train_command(config)


@app.command("train-project")
def train_project_cmd(
    path: str = typer.Argument(".", help="Path to the project to train on"),
    profile_name: str = typer.Option("", "--profile-name", "-n", help="Name for the training profile (defaults to project dir name)"),
) -> None:
    """Interactive training: label findings to generate a suppression profile for this project."""
    train_project_command(Path(path), profile_name=profile_name)


@app.command("upload-sarif")
def upload_sarif(
    path: str = typer.Argument(".", help="Path to the scan results directory or SARIF file"),
    token: str = typer.Option("", "--token", help="GitHub token (defaults to GITHUB_TOKEN env var)"),
    repo: str = typer.Option("", "--repo", help="GitHub repo (defaults to GITHUB_REPOSITORY env var)"),
) -> None:
    """Upload SARIF results to GitHub Code Scanning."""
    from codesentinel.reporters.sarif_uploader import upload_sarif_to_github

    sarif_path = Path(path)
    if sarif_path.is_dir():
        sarif_path = sarif_path / "results.sarif"

    if upload_sarif_to_github(sarif_path, token=token, repo=repo):
        console.print("[green]SARIF uploaded successfully[/green]")
    else:
        console.print("[red]SARIF upload failed[/red]")


@app.command("init-cicd")
def init_cicd(
    platform: str = typer.Option("github", "--platform", "-p", help="CI/CD platform (github, gitlab)"),
) -> None:
    """Generate CI/CD configuration files for automated scanning."""
    from codesentinel.cli.commands import init_cicd_command
    init_cicd_command(platform)


@app.command("template")
def template_cmd(
    action: str = typer.Argument("list", help="Action: list, show, remove, or update"),
    name: str = typer.Argument("", help="Template name (for show/remove)"),
) -> None:
    """List, show, remove, or create fix templates."""
    if action == "list":
        template_list_command()
    elif action == "show":
        if not name:
            console.print("[red]Usage: codesentinel template show <name>[/red]")
            return
        template_show_command(name)
    elif action == "remove":
        if not name:
            console.print("[red]Usage: codesentinel template remove <name>[/red]")
            return
        template_remove_command(name)
    elif action == "update":
        template_update_command()
    else:
        console.print(f"[red]Unknown action: {action}. Use list, show, remove, or update.[/red]")


def main() -> None:
    if len(sys.argv) <= 1:
        from codesentinel.cli.repl import repl
        repl()
    else:
        app()
