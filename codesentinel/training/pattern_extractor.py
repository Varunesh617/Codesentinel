"""Mines common patterns from vulnerable code diffs and generates regex rules."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Optional

from rich.console import Console
from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from codesentinel.training.diff_analyzer import DiffHunk
from codesentinel.training.models import MinedPattern, TrainingConfig, VulnCategory
from codesentinel.utils.logger import logger

console = Console()

SAFE_PATTERNS: dict[str, list[str]] = {
    "sql_injection": [
        r"execute\(.*params", r"execute\(.*parameters", r"execute\(.*\?", r"execute\(.*%s",
        r"parameterized", r"prepareStatement", r"\.prepare\(", r"\.execute\(.*\[",
        r"cursor\.execute\(.*,.*\)", r"parameterized_query",
        r"sqlalchemy\.text\(.*bind", r"safe_", r"sanitize",
    ],
    "command_injection": [
        r"shell\s*=\s*False", r"shlex\.quote", r"shlex\.split",
        r"subprocess\.run\(\[", r"subprocess\.Popen\(\[",
        r"subprocess\.call\(\[", r"os\.execvp", r"execve",
    ],
    "xss": [
        r"textContent", r"innerText", r"escape", r"sanitize",
        r"DOMPurify", r"encodeURIComponent",
        r"html\.escape", r"escape_html",
        r"template.*escape", r"autoescape",
        r"mark_safe", r"strip_tags",
    ],
    "path_traversal": [
        r"realpath", r"abspath", r"normpath",
        r"os\.path\.realpath", r"Path\.resolve",
        r"allowlist", r"validate.*path",
    ],
}


class PatternExtractor:
    """Extracts and generalizes code patterns from vulnerable/fixed diff hunks."""

    def __init__(self, config: TrainingConfig) -> None:
        self.config = config
        self.patterns: list[MinedPattern] = []

    def extract(self, hunks: list[DiffHunk]) -> list[MinedPattern]:
        grouped: dict[tuple[VulnCategory, str], list[DiffHunk]] = defaultdict(list)
        for h in hunks:
            grouped[(h.category, h.language)].append(h)

        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task("Extracting patterns...", total=len(grouped))

            for (cat, lang), group in grouped.items():
                progress.update(task, description=f"  Mining {cat.value} ({lang}) — {len(group)} hunks")
                if len(group) < self.config.min_pattern_occurrences:
                    progress.advance(task)
                    continue

                pattern = self._mine_pattern(cat, lang, group)
                if pattern:
                    self.patterns.append(pattern)
                progress.advance(task)

        return self.patterns

    def _mine_pattern(self, cat: VulnCategory, lang: str, hunks: list[DiffHunk]) -> Optional[MinedPattern]:
        vulnerable_lines = []
        fixed_lines = []
        examples = []

        for h in hunks:
            joined_vuln = " ".join(h.vulnerable_lines).strip()
            joined_fixed = " ".join(h.fixed_lines).strip()
            if joined_vuln:
                vulnerable_lines.append(joined_vuln)
                fixed_lines.append(joined_fixed)
                examples.append({
                    "file": h.file_path,
                    "vulnerable": joined_vuln[:200],
                    "fixed": joined_fixed[:200],
                    "line_old": h.start_line_old,
                    "line_new": h.start_line_new,
                })

        if len(vulnerable_lines) < self.config.min_pattern_occurrences:
            return None

        regex = self._generalize_to_regex(vulnerable_lines, lang, cat)
        if not regex:
            return None

        description = self._generate_description(cat, lang)
        fix_template = self._generate_fix_template(cat)

        return MinedPattern(
            category=cat,
            cwe=hunks[0].cwe,
            language=lang,
            regex_pattern=regex,
            description=description,
            severity=self._severity_for_category(cat),
            confidence="high" if len(vulnerable_lines) >= 5 else "medium",
            fix_template=fix_template,
            source_count=len(vulnerable_lines),
            source_examples=examples[:5],
        )

    def _generalize_to_regex(self, lines: list[str], lang: str, cat: VulnCategory) -> str:
        escaped = []
        for line in lines:
            esc = re.escape(line)
            escaped.append(esc)

        if not escaped:
            return ""

        common_start = self._longest_common_prefix(escaped)
        common_end = self._longest_common_suffix(escaped)

        if not common_start:
            return ""

        variable_part = self._find_variable_pattern(lines, cat)
        if variable_part and len(lines) >= 3:
            prefix = re.escape(variable_part["prefix"])
            suffix = re.escape(variable_part["suffix"])
            inner = variable_part["inner_pattern"]
            regex = f"{prefix}{inner}{suffix}"
        else:
            escaped0 = re.escape(lines[0])
            regex = escaped0[:80]

        if len(regex) < 8:
            return ""

        if len(regex) > 200:
            regex = regex[:200]

        return regex

    def _find_variable_pattern(self, lines: list[str], cat: VulnCategory) -> Optional[dict]:
        for line in lines:
            m = re.search(r'["\'][^"\']+["\']', line)
            if m:
                idx = m.start()
                prefix = line[:idx]
                suffix = line[m.end():]
                inner = r'["\']' + r'[^"\']+' + r'["\']'
                return {"prefix": prefix, "suffix": suffix, "inner_pattern": inner}

        for line in lines:
            m = re.search(r'\bf\b|format|%s|\+', line)
            if m:
                idx = m.start()
                prefix = line[:idx]
                suffix = line[idx:]
                inner = r'.*'
                return {"prefix": prefix, "suffix": suffix, "inner_pattern": inner}

        return None

    def _longest_common_prefix(self, strings: list[str]) -> str:
        if not strings:
            return ""
        prefix = strings[0]
        for s in strings[1:]:
            while not s.startswith(prefix):
                prefix = prefix[:-1]
                if not prefix:
                    return ""
        return prefix

    def _longest_common_suffix(self, strings: list[str]) -> str:
        if not strings:
            return ""
        rev = [s[::-1] for s in strings]
        suffix = self._longest_common_prefix(rev)
        return suffix[::-1]

    def _generate_description(self, cat: VulnCategory, lang: str) -> str:
        descriptions = {
            VulnCategory.SQL_INJECTION: f"SQL injection vulnerability in {lang} — string concatenation in query",
            VulnCategory.COMMAND_INJECTION: f"Command injection in {lang} — unsanitized input to shell execution",
            VulnCategory.PATH_TRAVERSAL: f"Path traversal in {lang} — user-controlled path in file operations",
            VulnCategory.XSS: f"Cross-Site Scripting (XSS) in {lang} — unsanitized output rendering",
            VulnCategory.SSRF: f"Server-Side Request Forgery in {lang} — user-controlled URL in HTTP request",
            VulnCategory.OPEN_REDIRECT: f"Open redirect in {lang} — user-controlled redirect target",
            VulnCategory.INSECURE_DESERIALIZATION: f"Insecure deserialization in {lang} — untrusted data deserialized",
            VulnCategory.HARDCODED_SECRET: f"Hardcoded secret in {lang} — credential in source code",
            VulnCategory.WEAK_CRYPTO: f"Weak cryptography in {lang} — deprecated algorithm usage",
            VulnCategory.MISSING_AUTH: f"Missing authentication in {lang} — endpoint without auth check",
            VulnCategory.RCE: f"Remote code execution risk in {lang} — unsafe code evaluation",
            VulnCategory.PROTOTYPE_POLLUTION: f"Prototype pollution in {lang} — unsafe object merge/assignment",
        }
        return descriptions.get(cat, f"Security issue in {lang}")

    def _generate_fix_template(self, cat: VulnCategory) -> str:
        templates = {
            VulnCategory.SQL_INJECTION: "Use parameterized queries with placeholders instead of string formatting",
            VulnCategory.COMMAND_INJECTION: "Use subprocess.run with a list of arguments, avoid shell=True",
            VulnCategory.PATH_TRAVERSAL: "Validate and sanitize file paths using allowlists and path.resolve()",
            VulnCategory.XSS: "Sanitize output with auto-escaping templates or DOMPurify",
            VulnCategory.SSRF: "Validate and restrict URLs to approved allowlists",
            VulnCategory.OPEN_REDIRECT: "Use an allowlist of approved redirect URLs",
            VulnCategory.INSECURE_DESERIALIZATION: "Use safe alternatives like json.loads instead of pickle",
            VulnCategory.HARDCODED_SECRET: "Move secrets to environment variables or secret manager",
            VulnCategory.WEAK_CRYPTO: "Use strong algorithms like SHA-256, AES-256-GCM",
            VulnCategory.MISSING_AUTH: "Add authentication middleware or decorator to protect endpoints",
            VulnCategory.RCE: "Avoid eval/exec with user input, use safe alternatives",
            VulnCategory.PROTOTYPE_POLLUTION: "Use Object.create(null) or freeze prototypes",
        }
        return templates.get(cat, "Review and fix this security issue")

    def _severity_for_category(self, cat: VulnCategory) -> str:
        mapping = {
            VulnCategory.SQL_INJECTION: "critical",
            VulnCategory.COMMAND_INJECTION: "critical",
            VulnCategory.RCE: "critical",
            VulnCategory.INSECURE_DESERIALIZATION: "critical",
            VulnCategory.PATH_TRAVERSAL: "high",
            VulnCategory.XSS: "high",
            VulnCategory.SSRF: "high",
            VulnCategory.HARDCODED_SECRET: "high",
            VulnCategory.WEAK_CRYPTO: "high",
            VulnCategory.MISSING_AUTH: "high",
            VulnCategory.OPEN_REDIRECT: "medium",
            VulnCategory.PROTOTYPE_POLLUTION: "high",
            VulnCategory.CODE_QUALITY: "low",
        }
        return mapping.get(cat, "medium")

    def print_summary(self) -> None:
        if not self.patterns:
            console.print("[yellow]No patterns extracted[/yellow]")
            return

        table = Table(title="Mined Security Patterns", show_header=True)
        table.add_column("Category", style="bold")
        table.add_column("Language")
        table.add_column("Samples")
        table.add_column("Severity")
        table.add_column("Pattern Preview")

        for p in sorted(self.patterns, key=lambda x: -x.source_count):
            preview = p.regex_pattern[:50] + "..." if len(p.regex_pattern) > 50 else p.regex_pattern
            table.add_row(
                p.category.value,
                p.language,
                str(p.source_count),
                p.severity,
                preview,
            )
        console.print(table)
        console.print(f"[green]Total patterns mined: {len(self.patterns)}[/green]")
