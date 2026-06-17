from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path
from typing import Optional

from prompt_toolkit import PromptSession
from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
from prompt_toolkit.completion import NestedCompleter
from prompt_toolkit.history import FileHistory
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.styles import Style
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from codesentinel.cli.commands import scan_command, report_command, watch_command, baseline_command, export_command
from codesentinel.models.config import Config, ScanConfig
from codesentinel.utils.logger import logger

console = Console()


def _banner() -> None:
    banner = Text()
    banner.append("CodeSentinel", style="bold cyan")
    banner.append(" — Interactive CLI", style="bold white")
    console.print()
    console.print(Panel(banner, border_style="cyan", subtitle="Type :help for commands"))
    console.print()


def _help_text() -> str:
    return (
        "[bold cyan]Commands[/bold cyan]\n"
        "  [green]scan [path][/green]         Scan a repository (default: .)\n"
        "  [green]serve[/green]               Start the web dashboard\n"
        "  [green]fix [path][/green]          Apply fixes from last scan\n"
        "  [green]report[/green]              Generate reports\n"
        "  [green]watch [path][/green]        Watch and re-scan on changes\n"
        "  [green]baseline [path][/green]     Generate a baseline\n"
        "  [green]export [format][/green]     Export findings\n"
        "  [green]init [path][/green]         Run setup wizard\n"
        "  [green]clear-cache[/green]         Clear scan cache\n"
        "\n[bold]Flags[/bold] (add after a command)\n"
        "  [yellow]--strict[/yellow]     Only CRITICAL/HIGH findings\n"
        "  [yellow]--json[/yellow]       JSON output\n"
        "  [yellow]--debug[/yellow]      Root cause analysis\n"
        "  [yellow]--fix[/yellow]        Auto-apply fixes\n"
        "  [yellow]--incremental[/yellow]  Only changed files\n"
        "  [yellow]--osv[/yellow]        Query OSV.dev advisories\n"
        "\n[bold]REPL Commands[/bold]\n"
        "  [magenta]:help[/magenta]       Show this help\n"
        "  [magenta]:clear[/magenta]      Clear screen\n"
        "  [magenta]:exit[/magenta]        Exit\n"
        "\nExamples:\n"
        "  [blue]scan . --strict --debug[/blue]\n"
        "  [blue]scan C:\\project --fix[/blue]\n"
        "  [blue]serve --port 9090[/blue]"
    )


def _parse_flags(args: list[str]) -> dict:
    flags: dict[str, object] = {
        "strict": False, "json": False, "debug": False, "fix": False,
        "incremental": False, "diff": False, "interactive": False,
        "verbose": False, "html": False, "osv": False,
    }
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("--"):
            name = arg[2:].replace("-", "_")
            if name in flags:
                if isinstance(flags[name], bool):
                    flags[name] = True
                elif i + 1 < len(args):
                    flags[name] = args[i + 1]
                    i += 1
            else:
                if i + 1 < len(args):
                    flags[name] = args[i + 1]
                    i += 1
        elif arg.startswith("-") and len(arg) == 2:
            short_map = {"s": "strict", "j": "json", "d": "debug", "f": "fix", "i": "interactive", "v": "verbose", "h": "html"}
            short_name = arg[1]
            if short_name in short_map:
                flags[short_map[short_name]] = True
        i += 1
    return flags


def _extract_positional(args: list[str]) -> tuple[list[str], list[str]]:
    positional: list[str] = []
    flag_args: list[str] = []
    for arg in args:
        if arg.startswith("--") or (arg.startswith("-") and len(arg) == 2):
            flag_args.append(arg)
        else:
            positional.append(arg)
    return positional, flag_args


def _run_command(line: str) -> bool:
    if not line.strip():
        return True
    if line.startswith(":"):
        cmd = line[1:].strip().lower()
        if cmd in ("exit", "quit", "q"):
            console.print("[cyan]Goodbye![/cyan]")
            return False
        if cmd in ("help", "h", "?"):
            console.print(Panel(_help_text(), title="Help", border_style="green"))
            return True
        if cmd == "clear":
            console.clear()
            _banner()
            return True
        console.print(f"[red]Unknown REPL command: :{cmd}[/red]")
        return True

    try:
        parts = shlex.split(line)
    except ValueError as e:
        console.print(f"[red]Error parsing: {e}[/red]")
        return True

    if not parts:
        return True

    command = parts[0].lower()
    args = parts[1:]

    path = "."
    for i, a in enumerate(args):
        if not a.startswith("-") and i < 1:
            path = a
            break

    flags = _parse_flags(args)
    is_osv = flags.pop("osv", False)

    if command == "scan":
        _run_scan(path, flags, is_osv)
    elif command == "serve":
        _run_serve(flags)
    elif command == "fix":
        _run_fix(path, flags)
    elif command == "report":
        _run_report(flags)
    elif command == "watch":
        _run_watch(path, flags)
    elif command == "baseline":
        _run_baseline(path, flags)
    elif command == "export":
        fmt = args[0] if args else "json"
        _run_export(fmt, flags)
    elif command == "init":
        _run_init(path)
    elif command == "clear-cache":
        _run_clear_cache()
    else:
        console.print(f"[red]Unknown command: {command}. Type :help for available commands.[/red]")

    return True


def _run_scan(path: str, flags: dict, use_osv: bool = False) -> None:
    config = ScanConfig(
        path=Path(path),
        exclude=[],
        severity=flags.get("severity", "low") if not flags.get("strict") else "high",
        threads=int(flags.get("threads", 4)),
        incremental=flags.get("incremental", False),
        json_output=flags.get("json", False),
        html_output=flags.get("html", False),
        strict=flags.get("strict", False),
        verbose=flags.get("verbose", False),
        fix=flags.get("fix", False),
        diff=flags.get("diff", False),
        diff_branch=flags.get("branch", "HEAD"),
        interactive=flags.get("interactive", False),
        ai_provider=flags.get("ai_provider", ""),
        ai_model=flags.get("ai_model", ""),
        ai_api_key=flags.get("ai_api_key", ""),
        ai_base_url=flags.get("ai_base_url", ""),
        debug=flags.get("debug", False),
    )
    if use_osv:
        os.environ["CODESENTINEL_USE_OSV"] = "1"
    scan_command(config)


def _run_serve(flags: dict) -> None:
    from codesentinel.server.app import serve
    host = flags.get("host", "127.0.0.1")
    port = int(flags.get("port", 8080))
    ssl_certfile = flags.get("ssl_cert", None) or flags.get("ssl_certfile", None)
    ssl_keyfile = flags.get("ssl_key", None) or flags.get("ssl_keyfile", None)
    serve(host=host, port=port, ssl_certfile=ssl_certfile, ssl_keyfile=ssl_keyfile)


def _run_fix(path: str, flags: dict) -> None:
    from codesentinel.models.finding import Finding
    from codesentinel.scanners.scanner import Scanner
    report_dir = flags.get("report_dir", "reports")
    findings_path = Path(report_dir) / "findings.json"
    if not findings_path.exists():
        console.print("[red]No previous scan data. Run 'scan' first.[/red]")
        return
    with findings_path.open() as f:
        import json
        data = json.load(f)
    findings_data = data.get("findings", [])
    if not findings_data:
        console.print("[yellow]No findings to fix[/yellow]")
        return
    findings = [Finding(**fd) for fd in findings_data]
    scan_config = ScanConfig(
        path=Path(path),
        interactive=flags.get("interactive", False),
        ai_provider=flags.get("ai_provider", "ollama"),
        ai_model=flags.get("ai_model", ""),
        ai_api_key=flags.get("ai_api_key", ""),
        ai_base_url=flags.get("ai_base_url", ""),
    )
    app_config = Config.load()
    scanner = Scanner(scan_config, app_config)
    fixed = scanner.fix(findings)
    console.print(f"[green]Fixed {len(fixed)} / {len(findings)} findings[/green]")
    for f in fixed:
        console.print(f"  [green]\u2713[/green] {f.title} at {f.file}:{f.line}")


def _run_report(flags: dict) -> None:
    report_dir = flags.get("report_dir", "reports")
    json_output = flags.get("json", False)
    report_command(Path(report_dir), json_output)


def _run_watch(path: str, flags: dict) -> None:
    interval = int(flags.get("interval", 60))
    watch_command(Path(path), interval)


def _run_baseline(path: str, flags: dict) -> None:
    output = flags.get("output", "codesentinel-baseline.json")
    baseline_command(Path(path), Path(output))


def _run_export(fmt: str, flags: dict) -> None:
    report_dir = flags.get("report_dir", "reports")
    export_command(fmt, Path(report_dir))


def _run_init(path: str) -> None:
    from codesentinel.cli.setup import setup_wizard
    setup_wizard(Path(path))


def _run_clear_cache() -> None:
    from codesentinel.cache.cache import ScanCache
    config = Config.load()
    cache = ScanCache(Path(config.cache_dir))
    cache.clear()
    cache.close()
    console.print("[green]Cache cleared[/green]")


def _build_completer() -> NestedCompleter:
    return NestedCompleter.from_nested_dict({
        "scan": None,
        "serve": None,
        "fix": None,
        "report": None,
        "watch": None,
        "baseline": None,
        "export": None,
        "init": None,
        "clear-cache": None,
        ":help": None,
        ":clear": None,
        ":exit": None,
        ":quit": None,
    })


def repl() -> None:
    """Start the CodeSentinel interactive REPL."""
    history_file = Path(Config.load().cache_dir) / ".repl_history"
    history_file.parent.mkdir(parents=True, exist_ok=True)

    style = Style.from_dict({
        "prompt": "ansicyan bold",
        "completion-menu.completion": "bg:#ansiblack #ansiwhite",
        "completion-menu.completion.current": "bg:#ansicyan #ansiblack",
    })

    session: PromptSession = PromptSession(
        history=FileHistory(str(history_file)),
        auto_suggest=AutoSuggestFromHistory(),
        completer=_build_completer(),
        style=style,
        complete_while_typing=True,
        enable_history_search=True,
    )

    _banner()

    while True:
        try:
            line = session.prompt(">>> ")
        except (EOFError, KeyboardInterrupt):
            console.print()
            console.print("[cyan]Goodbye![/cyan]")
            break

        if not _run_command(line):
            break


def main() -> None:
    """Entry point: drop into REPL unless subcommands passed."""
    if len(sys.argv) > 1:
        from codesentinel.cli.app import app
        app()
    else:
        repl()


if __name__ == "__main__":
    main()
