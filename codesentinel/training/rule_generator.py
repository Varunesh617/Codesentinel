"""Generates CodeSentinel-compatible detector classes from mined patterns."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from codesentinel.training.models import MinedPattern, TrainedDetector, TrainingConfig, VulnCategory
from codesentinel.utils.logger import logger

console = Console()


CLASS_TEMPLATE = '''class {class_name}:
    """Auto-generated detector from real-world vulnerability patterns.

    Source: Mined from {source_count} security fixes across GitHub repositories.
    CWE: {cwe}
    """
    languages = {{{lang_set}}}

    def __init__(self) -> None:
        self.name = "{title}"
        self.description = "{description}"
        self.severity = Severity.{severity}
        self.cwe = "{cwe}"
        self.patterns = {patterns}

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(content, 1):
            for pat in self.patterns:
                if pat.search(line):
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.{confidence},
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="{fix}",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings
'''


PATTERN_CONFIG_TEMPLATE = '''# Auto-generated secret/pattern config from training
# Source: Mined from {source_count} real-world security fixes
# Category: {category} ({cwe})

# To use, add to your pyproject.toml under [tool.codesentinel.secret_patterns]
# or include in a custom analyzer.

# {description}
# Example vulnerability:
#   {example_vuln}
# Example fix:
#   {example_fix}
# {pattern_comment}
'''


class RuleGenerator:
    """Generates CodeSentinel-compatible rules from mined patterns."""

    def __init__(self, config: TrainingConfig) -> None:
        self.config = config
        self.generated: list[TrainedDetector] = []

    def generate(self, patterns: list[MinedPattern]) -> list[TrainedDetector]:
        for pattern in patterns:
            detector = self._create_detector(pattern)
            if detector:
                self.generated.append(detector)
        return self.generated

    def _create_detector(self, pattern: MinedPattern) -> Optional[TrainedDetector]:
        class_name = self._class_name(pattern)
        severity_enum = pattern.severity.upper()
        confidence_enum = pattern.confidence.upper()

        patterns_code = self._format_patterns([pattern.regex_pattern])
        if not patterns_code:
            return None

        lang_set = f'"{pattern.language}"' if pattern.language != "unknown" else ""
        examples = pattern.source_examples[:2]

        source_refs = [f"{e['file']}" for e in examples if e.get('file')]
        fix_escaped = pattern.fix_template.replace('"', '\\"')

        code = CLASS_TEMPLATE.format(
            class_name=class_name,
            source_count=pattern.source_count,
            cwe=pattern.cwe,
            lang_set=lang_set,
            title=pattern.description.split("—")[0].strip() or pattern.category.value.replace("_", " ").title(),
            description=pattern.description,
            severity=severity_enum,
            patterns=patterns_code,
            confidence=confidence_enum,
            fix=fix_escaped,
        )

        return TrainedDetector(
            class_name=class_name,
            category=pattern.category,
            cwe=pattern.cwe,
            severity=pattern.severity,
            languages=[pattern.language] if pattern.language != "unknown" else [],
            patterns=[pattern.regex_pattern],
            description=pattern.description,
            fix_advice=pattern.fix_template,
            code_output=code,
            source_commits=source_refs,
        )

    def _class_name(self, pattern: MinedPattern) -> str:
        parts = pattern.category.value.split("_")
        name = "".join(p.capitalize() for p in parts)
        if pattern.language and pattern.language != "unknown":
            return f"{name}{pattern.language.capitalize()}Detector"
        return f"{name}Detector"

    def _format_patterns(self, patterns: list[str]) -> str:
        if not patterns:
            return "[]"
        formatted = "[\n"
        for p in patterns:
            if not p:
                continue
            # Use repr() to safely embed any string into Python source code
            safe = repr(p)
            formatted += f"            re.compile({safe}),\n"
        formatted += "        ]"
        return formatted

    def save_detectors(self, output_dir: Path) -> list[Path]:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        saved: list[Path] = []
        all_code = self._generate_unified_module()

        unified_path = output_dir / "trained_detectors.py"
        unified_path.write_text(all_code, encoding="utf-8")
        saved.append(unified_path)

        config_path = output_dir / "trained_config.py"
        config_path.write_text(self._generate_config_module(), encoding="utf-8")
        saved.append(config_path)

        return saved

    def _generate_unified_module(self) -> str:
        seen_imports = set()
        lines = [
            '"""Auto-generated security detectors — trained from real-world vulnerability patterns."""',
            '',
            'from __future__ import annotations',
            '',
            'import re',
            '',
            'from codesentinel.models.finding import Category, Confidence, Finding, Severity',
            '',
            '',
        ]
        seen_imports.update({'from __future__ import annotations', 'import re',
                             'from codesentinel.models.finding import Category, Confidence, Finding, Severity'})

        for detector in self.generated:
            code = detector.code_output
            # Strip any import lines from the individual detector code
            clean_lines = []
            for cl in code.split('\n'):
                stripped = cl.strip()
                if stripped in seen_imports:
                    continue
                if stripped.startswith(('import ', 'from ')):
                    seen_imports.add(stripped)
                    continue
                clean_lines.append(cl)
            lines.extend(clean_lines)
            lines.append("")

        lines.append("")
        lines.append("TRAINED_DETECTORS: list = [")
        for d in self.generated:
            lines.append(f"    {d.class_name}() if {d.class_name} else None,")
        lines.append("]")
        lines.append("")

        return "\n".join(lines)

    def _generate_config_module(self) -> str:
        lines = [
            '"""Auto-generated pattern config — import into pyproject.toml or analyzers."""',
            "",
        ]

        for d in self.generated:
            example = d.source_commits[0] if d.source_commits else "unknown"
            lines.append(PATTERN_CONFIG_TEMPLATE.format(
                source_count=len(d.source_commits),
                category=d.category.value,
                cwe=d.cwe,
                description=d.description,
                example_vuln=example,
                example_fix=d.fix_advice,
                pattern_comment=f"# Pattern: {d.patterns[0] if d.patterns else 'N/A'}",
            ))

        return "\n".join(lines)

    def print_results(self) -> None:
        if not self.generated:
            console.print("[yellow]No detectors generated[/yellow]")
            return

        table = Table(title="Generated Detectors", show_header=True)
        table.add_column("Detector", style="bold")
        table.add_column("Category")
        table.add_column("Severity")
        table.add_column("Samples")
        table.add_column("Status")

        for d in self.generated:
            table.add_row(
                d.class_name,
                d.category.value,
                d.severity,
                str(len(d.source_commits)),
                "[green]Ready[/green]" if d.code_output else "[red]Failed[/red]",
            )
        console.print(table)
        console.print(f"[green]Total detectors generated: {len(self.generated)}[/green]")
