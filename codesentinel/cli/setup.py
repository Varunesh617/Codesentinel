from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table
from rich.text import Text

from codesentinel.utils.logger import logger

console = Console()


def _check_python_version() -> bool:
    ok = sys.version_info >= (3, 12)
    if not ok:
        console.print("[red]CodeSentinel requires Python 3.12 or later.[/red]")
        console.print(f"  You have: [yellow]{sys.version}[/yellow]")
    return ok


def _prompt_severity() -> str:
    console.print("\n[bold]Minimum severity to report:[/bold]")
    console.print("  [red]critical[/red]  â€” only critical issues")
    console.print("  [orange1]high[/orange1]      â€” critical + high")
    console.print("  [blue]medium[/blue]    â€” critical + high + medium")
    console.print("  [green]low[/green]       â€” everything (default)")
    return Prompt.ask("  Severity", default="low", choices=["critical", "high", "medium", "low"])


def _prompt_extras() -> tuple[bool, bool, bool]:
    console.print("\n[bold]Optional features to install:[/bold]")
    install_ai = Confirm.ask("  AI-powered fix suggestions", default=False)
    install_web = Confirm.ask("  Web dashboard (codesentinel serve)", default=False)
    install_html = Confirm.ask("  HTML report generation", default=False)
    return install_ai, install_web, install_html


def _prompt_ai_provider() -> dict | None:
    console.print("\n[bold]AI Provider Setup[/bold]")
    console.print("  AI models can generate and apply fixes automatically.")
    console.print("  Choose one or skip (template-based fixes work without AI):\n")
    console.print("  [green]0[/green]  Skip â€” use template fixes only (no AI)")
    console.print("  [green]1[/green]  [bold]Ollama[/bold]  â€” free, local, private")
    console.print("  [green]2[/green]  [bold]OpenAI[/bold]  â€” cloud (gpt-4o, etc.)")
    console.print("  [green]3[/green]  [bold]Anthropic[/bold] â€” cloud (claude)")
    console.print("  [green]4[/green]  [bold]Custom[/bold]  â€” any OpenAI-compatible endpoint")

    choice = Prompt.ask("  Choose", default="0", choices=["0", "1", "2", "3", "4"])

    if choice == "0":
        return None
    elif choice == "1":
        console.print("\n[bold]Ollama Setup[/bold]")
        host = Prompt.ask("  Ollama host", default="http://localhost:11434")
        model = Prompt.ask("  Model", default="codellama:7b")
        return {"provider": "ollama", "model": model, "host": host}
    elif choice == "2":
        console.print("\n[bold]OpenAI Setup[/bold]")
        console.print("  [dim]Set OPENAI_API_KEY environment variable for the API key.[/dim]")
        model = Prompt.ask("  Model", default="gpt-4o")
        return {"provider": "openai", "model": model}
    elif choice == "3":
        console.print("\n[bold]Anthropic Setup[/bold]")
        console.print("  [dim]Set ANTHROPIC_API_KEY environment variable for the API key.[/dim]")
        model = Prompt.ask("  Model", default="claude-sonnet-4-20250514")
        return {"provider": "anthropic", "model": model}
    elif choice == "4":
        console.print("\n[bold]Custom Provider Setup[/bold]")
        console.print("  Works with any OpenAI-compatible API (vLLM, Together, Groq, etc.)")
        console.print("  [dim]Set CUSTOM_API_KEY environment variable if needed.[/dim]")
        base_url = Prompt.ask("  Base URL", default="http://localhost:8000/v1")
        model = Prompt.ask("  Model name", default="")
        return {"provider": "custom", "model": model, "base_url": base_url}


def _prompt_diff_defaults() -> tuple[bool, str]:
    console.print("\n[bold]Git Diff Mode[/bold]")
    console.print("  When enabled, `codesentinel scan` only scans files changed since")
    console.print("  a specific git branch. Useful for CI/CD and quick checks.")
    enabled = Confirm.ask("  Enable diff mode by default?", default=False)
    branch = "HEAD"
    if enabled:
        branch = Prompt.ask("  Diff against branch", default="HEAD")
    return enabled, branch


def _prompt_interactive_fix() -> bool:
    console.print("\n[bold]Interactive Fix Mode[/bold]")
    console.print("  When enabled, each fix is previewed for approval before applying.")
    return Confirm.ask("  Enable interactive fix mode?", default=False)


def _prompt_debug_mode() -> bool:
    console.print("\n[bold]Debug Mode[/bold]")
    console.print("  When enabled, 'codesentinel scan' shows detailed root cause")
    console.print("  analysis for each finding, including severity, impact, code")
    console.print("  context, and recommended fix steps.")
    return Confirm.ask("  Enable debug mode by default?", default=False)


def _write_config(config: dict, path: Path) -> None:
    pyproject = path / "pyproject.toml"
    new_section = _format_config_toml(config)

    if pyproject.exists():
        content = pyproject.read_text(encoding="utf-8")
        if "[tool.codesentinel]" in content:
            import re
            section_pattern = re.compile(
                r"(\[tool\.codesentinel\].*?)(?=\n\[|\Z)", re.DOTALL
            )
            if section_pattern.search(content):
                content = section_pattern.sub(new_section.strip(), content, count=1)
            else:
                content += "\n" + new_section
        else:
            content += "\n" + new_section
        pyproject.write_text(content, encoding="utf-8")
        console.print(f"\n[green]Updated {pyproject}[/green]")
    else:
        pyproject.write_text(new_section, encoding="utf-8")
        console.print(f"\n[green]Created {pyproject}[/green]")


def _format_config_toml(config: dict) -> str:
    parts = ['# CodeSentinel configuration â€” added by `codesentinel init`']
    parts.append('[tool.codesentinel]')
    parts.append(f'severity_threshold = "{config.get("severity", "low")}"')
    parts.append(f"threads = {config.get('threads', 4)}")
    parts.append(f"incremental = false")
    parts.append(f"exclude = []")
    parts.append(f"debug = {str(config.get('debug', False)).lower()}")

    if config.get("diff_enabled"):
        parts.append(f'diff_enabled = true')
        parts.append(f'diff_branch = "{config.get("diff_branch", "HEAD")}"')

    if config.get("interactive_mode"):
        parts.append(f'interactive_mode = true')

    ai = config.get("ai")
    if ai:
        parts.append("")
        parts.append("[tool.codesentinel.fix]")
        parts.append(f'enabled = true')
        parts.append(f'provider = "{ai["provider"]}"')
        for key in ("model", "host", "base_url", "api_type"):
            if ai.get(key):
                val = ai[key]
                parts.append(f'{key} = "{val}"')

    parts.append("")
    return "\n".join(parts)


def _print_summary(config: dict) -> None:
    table = Table(title="Setup Complete", title_style="bold green")
    table.add_column("Setting", style="cyan")
    table.add_column("Value")

    table.add_row("Severity threshold", config.get("severity", "low"))
    table.add_row("Threads", str(config.get("threads", 4)))
    table.add_row("Diff mode", "yes" if config.get("diff_enabled") else "no")
    table.add_row("Interactive fix", "yes" if config.get("interactive_mode") else "no")
    table.add_row("Debug mode", "yes" if config.get("debug") else "no")

    ai = config.get("ai")
    if ai:
        table.add_row("AI provider", ai["provider"])
        table.add_row("AI model", ai.get("model", "default"))
    else:
        table.add_row("AI provider", "none (template fixes only)")

    console.print("\n")
    console.print(table)

    install_ai = config.get("_install_ai")
    install_web = config.get("_install_web")
    install_html = config.get("_install_html")

    extras = []
    if install_ai:
        extras.append("ai")
    if install_web:
        extras.append("web")
    if install_html:
        extras.append("html")

    if extras:
        extra_str = ",".join(extras)
        console.print(Panel(
            f"[bold]Next steps:[/bold]\n\n"
            f"1. Install extras:\n"
            f"   [bold]pip install \"codesentinel[{extra_str}]\"[/bold]\n\n"
            f"2. Run a scan:\n"
            f"   [bold]codesentinel scan .[/bold]\n\n"
            f"3. View the web dashboard:\n"
            f"   [bold]codesentinel serve[/bold]\n\n"
            f"4. Re-run this wizard anytime:\n"
            f"   [bold]codesentinel init[/bold]",
            title="Next Steps",
            border_style="cyan",
        ))
    else:
        console.print(Panel(
            f"[bold]Next steps:[/bold]\n\n"
            f"1. Run a scan:\n"
            f"   [bold]codesentinel scan .[/bold]\n\n"
            f"2. Re-run this wizard anytime:\n"
            f"   [bold]codesentinel init[/bold]",
            title="Next Steps",
            border_style="cyan",
        ))


def setup_wizard(path: Optional[Path] = None) -> None:
    console.print()
    console.print(Panel(
        "[bold cyan]+------------------------------------+\n"
        "|       CodeSentinel Setup Wizard       |\n"
        "+------------------------------------+[/bold cyan]\n\n"
        "This wizard will help you configure CodeSentinel\n"
        "for your project. All settings are optional.",
        border_style="cyan",
    ))

    if not _check_python_version():
        return

    project_path = path or Path(".")
    project_path = project_path.resolve()

    console.print(f"\n[dim]Project directory: {project_path}[/dim]")

    # 1. Install extras
    install_ai, install_web, install_html = _prompt_extras()

    # 2. AI provider (only if they want AI)
    ai_config = None
    if install_ai:
        ai_config = _prompt_ai_provider()
    else:
        want_ai = Confirm.ask("\n  Set up an AI provider anyway? (you can install extras later)", default=False)
        if want_ai:
            install_ai = True
            ai_config = _prompt_ai_provider()

    # 3. Scan defaults
    severity = _prompt_severity()

    threads = IntPrompt.ask("  Threads for parallel scanning", default=4)

    # 4. Diff mode
    diff_enabled, diff_branch = _prompt_diff_defaults()

    # 5. Interactive fix mode
    interactive_mode = _prompt_interactive_fix()

    # 6. Debug mode
    debug_mode = _prompt_debug_mode()

    # Build config
    config = {
        "severity": severity,
        "threads": threads,
        "diff_enabled": diff_enabled,
        "diff_branch": diff_branch,
        "interactive_mode": interactive_mode,
        "ai": ai_config,
        "_install_ai": install_ai,
        "_install_web": install_web,
        "_install_html": install_html,
    }

    # Confirm
    console.print("\n")
    if not Confirm.ask("Apply these settings?", default=True):
        console.print("[yellow]Setup cancelled.[/yellow]")
        return

    # Write
    _write_config(config, project_path)

    # Summary
    _print_summary(config)

