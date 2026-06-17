from __future__ import annotations

import os
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from codesentinel.models.finding import Finding, Severity

try:
    # Test if stdout supports Unicode — fall back to safe ASCII on legacy Windows consoles
    "test\u2002".encode(sys.stdout.encoding or "utf-8", errors="strict")
    _CAN_ENCODE = True
except (UnicodeEncodeError, UnicodeDecodeError, LookupError):
    _CAN_ENCODE = False

console = Console()

ROOT_CAUSE_MAP: dict[str, dict[str, str]] = {
    "SQL Injection": {
        "root_cause": "User-controlled data is concatenated into a SQL query string instead of using parameterized queries. This allows an attacker to inject malicious SQL commands by crafting special input values.",
        "impact": "An attacker can read, modify, or delete arbitrary data in the database. In some configurations, they may also execute operating system commands on the database server, leading to full compromise.",
    },
    "Command Injection": {
        "root_cause": "User input is passed to a shell or command execution function (e.g., os.system, subprocess with shell=True) without proper sanitization. This allows an attacker to inject arbitrary operating system commands.",
        "impact": "An attacker can execute arbitrary commands on the server, potentially gaining full control over the system, accessing sensitive data, or using it as a pivot point for further attacks.",
    },
    "Path Traversal": {
        "root_cause": "User-controlled input is used in file system operations (open, read, write) without proper validation or sanitization. This allows an attacker to access files outside the intended directory.",
        "impact": "An attacker can read, write, or delete arbitrary files on the system, potentially accessing sensitive configuration, credentials, or source code, or overwriting critical application files.",
    },
    "Unsafe Eval/Exec Usage": {
        "root_cause": "The code uses eval(), exec(), or similar dynamic code execution functions with data that may contain user-controlled values. This allows arbitrary code injection.",
        "impact": "An attacker can execute arbitrary Python/JavaScript code on the server, leading to complete system compromise, data exfiltration, or denial of service.",
    },
    "Unsafe Deserialization": {
        "root_cause": "The application uses insecure deserialization libraries (pickle, yaml.load, marshal) that can execute arbitrary code during the deserialization process when processing untrusted data.",
        "impact": "An attacker can trigger remote code execution by crafting a malicious serialized object, potentially gaining full control over the application server.",
    },
    "Hardcoded Secrets": {
        "root_cause": "Sensitive credentials (API keys, passwords, tokens) are hardcoded directly in the source code instead of being stored in environment variables or a secret manager.",
        "impact": "Anyone with access to the source code (including version control history) can extract these credentials and use them to access external services, databases, or APIs.",
    },
    "Hardcoded Secret": {
        "root_cause": "Sensitive credentials (API keys, passwords, tokens) are hardcoded directly in the source code instead of being stored in environment variables or a secret manager.",
        "impact": "Anyone with access to the source code (including version control history) can extract these credentials and use them to access external services, databases, or APIs.",
    },
    "Cross-Site Scripting (XSS)": {
        "root_cause": "User-controlled data is rendered in HTML without proper escaping or sanitization. This allows an attacker to inject malicious JavaScript that executes in other users' browsers.",
        "impact": "An attacker can steal session cookies, redirect users to malicious sites, deface the application, or perform actions on behalf of authenticated users.",
    },
    "Weak Cryptography": {
        "root_cause": "The application uses deprecated or weak cryptographic algorithms (MD5, SHA-1, DES, RC4) that are vulnerable to collision attacks, brute-force attacks, or other cryptographic breaks.",
        "impact": "An attacker can forge digital signatures, decrypt sensitive data, or bypass authentication mechanisms by exploiting weaknesses in these algorithms.",
    },
    "Missing Authentication Check": {
        "root_cause": "An API endpoint or route is exposed without requiring authentication, allowing unauthenticated users to access potentially sensitive functionality or data.",
        "impact": "Unauthenticated users can access protected resources, perform privileged operations, or exfiltrate sensitive data without proper authorization.",
    },
    "Dangerous Subprocess Usage": {
        "root_cause": "A subprocess is launched with shell=True or using OS command execution functions, which can inadvertently execute malicious commands if any part of the command string is user-controlled.",
        "impact": "An attacker who can influence any part of the command string can execute arbitrary system commands, leading to server compromise.",
    },
    "Open Redirect": {
        "root_cause": "The application redirects users to a URL provided in user input without validating the target destination. This allows an attacker to redirect users to phishing or malicious sites.",
        "impact": "An attacker can create convincing phishing attacks by using the trusted application domain to redirect users to malicious websites, stealing credentials or spreading malware.",
    },
    "Dead Code": {
        "root_cause": "Code exists that is unreachable (e.g., after a return statement, or inside a never-true conditional) and will never execute.",
        "impact": "Dead code increases maintenance burden, confuses developers, and may indicate incomplete refactoring or leftover debug logic that could hide security issues.",
    },
    "Duplicate Code": {
        "root_cause": "Similar or identical code blocks appear in multiple places, indicating copy-paste programming rather than proper abstraction.",
        "impact": "Duplicate code increases maintenance costs - bugs fixed in one location are often left unfixed in duplicates, leading to inconsistent behavior and regressions.",
    },
    "Excessive Complexity": {
        "root_cause": "A function has too many branching paths (if/else, loops, exception handlers), making it difficult to understand, test, and maintain.",
        "impact": "Complex functions are more likely to contain bugs, are harder to security-review, and resist thorough unit testing, increasing the risk of undetected vulnerabilities.",
    },
    "Large Function/Class": {
        "root_cause": "A function or class exceeds recommended size limits, indicating it likely violates the Single Responsibility Principle by doing too many things.",
        "impact": "Large modules are difficult to understand, test, and maintain. They increase the likelihood of bugs and make code review less effective.",
    },
    "Unused Import": {
        "root_cause": "A module or symbol is imported but never referenced in the code, indicating dead code or incomplete refactoring.",
        "impact": "Unused imports slow down startup time, mislead developers about available dependencies, and may indicate leftover code from removed functionality.",
    },
    "Missing Error Handling": {
        "root_cause": "A potentially failing operation (file I/O, network request, JSON parsing) is performed without being wrapped in a try/except block to handle errors gracefully.",
        "impact": "Unhandled exceptions can crash the application, leak stack traces to users (revealing internal implementation details), or leave resources in an inconsistent state.",
    },
    "Excessive Nesting": {
        "root_cause": "Code is nested too deeply (typically 5+ levels of indentation), making it difficult to follow the logic flow.",
        "impact": "Deeply nested code is hard to read, test, and maintain. It often hides bugs and makes security review challenging.",
    },
    "God Object / God Class": {
        "root_cause": "A class has grown too large (300+ lines) and likely handles multiple unrelated responsibilities instead of following the Single Responsibility Principle.",
        "impact": "God objects are difficult to maintain, test, and extend. Changes to one part of the class can have unexpected side effects on other parts.",
    },
    "Tight Coupling": {
        "root_cause": "A file has excessive import/dependency references, indicating it knows too much about other parts of the system and is tightly coupled to them.",
        "impact": "Tightly coupled code is difficult to change, test in isolation, or reuse. A change in one module often forces cascading changes in dependent modules.",
    },
    "Cross-Language Dependency": {
        "root_cause": "A file in one language depends on a file in a different language, creating a cross-language dependency that may be fragile.",
        "impact": "Cross-language dependencies are harder to debug, may break due to interface mismatches, and complicate the build and deployment process.",
    },
    "Layer Violation": {
        "root_cause": "A domain-layer module depends directly on an infrastructure-layer module, violating the Dependency Inversion Principle and creating tight coupling to implementation details.",
        "impact": "Layer violations make the codebase rigid - changing infrastructure (e.g., switching databases) requires modifying domain logic, which should be independent of infrastructure concerns.",
    },
}


def _get_root_cause(finding: Finding) -> str:
    info = ROOT_CAUSE_MAP.get(finding.title)
    if info:
        return info["root_cause"]
    return f"Potential {finding.title.lower()} issue detected in {finding.file}:{finding.line}. Review the code for security or quality concerns."


def _get_impact(finding: Finding) -> str:
    info = ROOT_CAUSE_MAP.get(finding.title)
    if info:
        return info["impact"]
    return "This finding may have security, reliability, or maintainability implications depending on the context."


def _get_remediation_steps(finding: Finding) -> str:
    if finding.fix_code:
        return f"Apply the suggested fix:\n  {finding.fix_code}"
    if finding.fix:
        return finding.fix
    return "Review and address the issue based on the finding description and severity."


def _sanitize(text: str) -> str:
    """Replace characters that can't be encoded on legacy Windows consoles."""
    if _CAN_ENCODE:
        return text
    return text.encode(sys.stdout.encoding or "utf-8", errors="replace").decode(sys.stdout.encoding or "utf-8")

TRUNCATION_HINT = "[dim](truncated to {n} words - use --full-debug or set CODESENTINEL_DEBUG_FULL=1 for full text)[/dim]"


def _truncate_text(text: str, max_words: int = 60) -> str:
    words = text.split()
    if len(words) <= max_words:
        return text
    truncated = " ".join(words[:max_words])
    return f"{truncated}...\n{TRUNCATION_HINT.format(n=max_words)}"


def _build_code_snippet(code_lines: list[str], line: int, full: bool = False) -> str:
    if not code_lines or not (1 <= line <= len(code_lines)):
        return "  (file not found or line out of range)"

    if full:
        start = max(0, line - 3)
        end = min(len(code_lines), line + 2)
    else:
        start = max(0, line - 1)
        end = min(len(code_lines), line)

    lines_out: list[str] = []
    for i in range(start, end):
        prefix = ">" if i + 1 == line else " "
        lines_out.append(f"  {prefix} {i + 1}: {code_lines[i]}")

    if not full:
        above = line - 2
        below = len(code_lines) - line
        hints = []
        if above > 0:
            hints.append(f"+{above} above")
        if below > 0:
            hints.append(f"+{below} below")
        if hints:
            lines_out.append(f"  [dim]({', '.join(hints)} - --full-debug for full context)[/dim]")

    return "\n".join(lines_out)


def render_debug_report(findings: list[Finding], repo_path: Path, full_debug: bool = False) -> None:
    if not findings:
        console.print("[green]No findings to analyze.[/green]")
        return

    full = full_debug or os.environ.get("CODESENTINEL_DEBUG_FULL", "").lower() in ("1", "true", "yes")

    severity_order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
    sorted_findings = sorted(findings, key=lambda f: (severity_order.get(f.severity, 99), f.file, f.line))

    by_file: dict[str, list[Finding]] = {}
    for f in sorted_findings:
        by_file.setdefault(f.file, []).append(f)

    total = len(sorted_findings)
    files_affected = len(by_file)

    console.print()
    console.print(Panel(
        f"[bold red]Root Cause Analysis Report[/bold red]\n"
        f"Total findings: {total} | Files affected: {files_affected}",
        border_style="red",
    ))

    for file_path, file_findings in sorted(by_file.items()):
        full_path = repo_path / file_path
        code_lines: list[str] = []
        if full_path.exists():
            try:
                code_lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                code_lines = []

        console.print()
        console.print(f"[bold cyan]File:[/bold cyan] {file_path} [dim]({len(file_findings)} finding(s))[/dim]")

        for finding in file_findings:
            sev_style = {
                Severity.CRITICAL: "red",
                Severity.HIGH: "orange1",
                Severity.MEDIUM: "blue",
                Severity.LOW: "green",
                Severity.INFO: "dim",
            }.get(finding.severity, "")
            sev_label = f"[{sev_style}]{finding.severity.value.upper()}[/{sev_style}]"

            cwe_tag = f" | CWE: {finding.cwe}" if finding.cwe else ""

            line = finding.line
            snippet_text = _build_code_snippet(code_lines, line, full=full)

            root_cause = _get_root_cause(finding)
            impact = _get_impact(finding)
            if not full:
                root_cause = _truncate_text(root_cause, max_words=60)
                impact = _truncate_text(impact, max_words=60)

            remediation = _get_remediation_steps(finding)

            content = Text()
            content.append(_sanitize(f"Severity: "), style="bold")
            content.append(_sanitize(f"{finding.severity.value.upper()}"), style=sev_style)
            if finding.cwe:
                content.append(_sanitize(f"\nCWE: {finding.cwe}"), style="dim")
            content.append(_sanitize(f"\nConfidence: {finding.confidence.value}"), style="dim")
            content.append(_sanitize(f"\n\nRoot Cause:\n"), style="bold yellow")
            content.append(_sanitize(root_cause))
            content.append(_sanitize(f"\n\nImpact:\n"), style="bold yellow")
            content.append(_sanitize(impact))
            content.append(_sanitize(f"\n\nCode at line {line}:"), style="bold yellow")
            content.append(_sanitize(f"\n{snippet_text}"))
            if finding.evidence:
                content.append(_sanitize(f"\n\nMatched Evidence:\n"), style="bold yellow")
                content.append(_sanitize(finding.evidence))
            content.append(_sanitize(f"\n\nRecommended Fix:\n"), style="bold yellow")
            content.append(_sanitize(remediation))

            console.print()
            console.print(Panel(
                content,
                title=f"{sev_label} {finding.title}",
                subtitle=f"{finding.file}:{finding.line}{cwe_tag}",
                border_style=sev_style,
                padding=(1, 2),
            ))

    console.print()
    console.print(f"[bold]Summary:[/bold] {total} findings across {files_affected} files")
