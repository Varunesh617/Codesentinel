from __future__ import annotations

import re
from collections import defaultdict
from typing import Optional

from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.scanners.discovery import FileInfo
from codesentinel.utils.logger import logger


class ArchitectureAnalyzer:
    languages: Optional[set[str]] = None

    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.import_graph: dict[str, set[str]] = defaultdict(set)
        self.module_sizes: dict[str, int] = {}
        self.file_map: dict[str, str] = {}

    def analyze(self, file_info: FileInfo) -> None:
        try:
            content = file_info.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return

        rel_path = file_info.rel_path

        # Skip auto-generated or boilerplate files
        if re.search(r"(^|[/\\])(migrations[/\\]|models_auto\.py$|init_db\.sql$|.*\.css$)", rel_path):
            return
        self.file_map[rel_path] = file_info.language
        self.module_sizes[rel_path] = len(content)

        self._extract_imports(content, rel_path)
        self._detect_god_object(content, rel_path)
        self._detect_tight_coupling(file_info, content)

    def _extract_imports(self, content: list[str], file: str) -> None:
        patterns = {
            "python": [
                re.compile(r"import\s+(\w+)"),
                re.compile(r"from\s+(\w+(?:\.\w+)*)\s+import"),
            ],
            "javascript": [
                re.compile(r"(?:import|require)\s*\(?\s*['\"](.+?)['\"]"),
                re.compile(r"from\s+['\"](.+?)['\"]"),
            ],
            "typescript": [
                re.compile(r"(?:import|require)\s*\(?\s*['\"](.+?)['\"]"),
                re.compile(r"from\s+['\"](.+?)['\"]"),
            ],
            "go": [
                re.compile(r'import\s+["](.+?)["]'),
                re.compile(r'import\s+\(([^)]+)\)'),
            ],
            "java": [
                re.compile(r"import\s+([\w.]+)"),
            ],
            "rust": [
                re.compile(r"(?:use|extern crate)\s+([\w:]+)"),
            ],
            "csharp": [
                re.compile(r"using\s+(?:static\s+)?([\w.]+)\s*;"),
            ],
            "php": [
                re.compile(r"use\s+([\w\\\\]+)(?:\s+as\s+\w+)?\s*;"),
                re.compile(r"require(?:_once)?\s+['\"](.+?)['\"]"),
            ],
            "ruby": [
                re.compile(r"require\s+['\"](.+?)['\"]"),
                re.compile(r"include\s+(?:\w+(?:::\w+)*)"),
            ],
            "kotlin": [
                re.compile(r"import\s+([\w.]+)"),
            ],
            "swift": [
                re.compile(r"import\s+(?:class|struct|enum|protocol|func|let|var)?\s*(\w+)"),
            ],
            "scala": [
                re.compile(r"import\s+([\w.]+)"),
            ],
            "dart": [
                re.compile(r"import\s+['\"](.+?)['\"]"),
                re.compile(r"import\s+(?:package:|dart:)([\w./]+)"),
            ],
        }

        lang_patterns = patterns.get(self.file_map.get(file, ""), [])
        if not lang_patterns:
            return

        text = "\n".join(content)
        for pat in lang_patterns:
            for m in pat.finditer(text):
                imported = m.group(1).split(".")[0]
                if imported and imported != file.split(".")[0]:
                    self.import_graph[file].add(imported)

    def _detect_god_object(self, content: list[str], file: str) -> None:
        class_pattern = re.compile(
            r"(?:"
            r"class\s+(\w+)"              # Python, Java, JS, C++, C#, PHP, Kotlin, etc.
            r"|type\s+(\w+)\s+struct"     # Go struct
            r"|type\s+(\w+)\s+interface"  # Go interface
            r"|struct\s+(\w+)"            # Rust struct
            r"|trait\s+(\w+)"             # Rust trait
            r")"
        )
        current_class = ""
        class_start = 0
        class_indent = 0

        for i, line in enumerate(content):
            m = class_pattern.search(line)
            if m:
                curr_indent = len(line) - len(line.lstrip())
                if current_class and curr_indent <= class_indent:
                    count = i - class_start
                    if count > 300:
                        self.findings.append(
                            Finding(
                                title="God Object / God Class",
                                severity=Severity.HIGH,
                                confidence=Confidence.MEDIUM,
                                file=file,
                                line=class_start,
                                description=f"Class '{current_class}' has {count} lines and may be a God Object",
                                evidence=f"Class spans lines {class_start}-{i}",
                                fix="Split this class into smaller, focused classes following Single Responsibility Principle",
                                category=Category.ARCHITECTURE,
                            )
                        )
                current_class = m.group(1)
                class_start = i + 1
                class_indent = curr_indent

        if current_class:
            end = len(content)
            for i in range(class_start, len(content)):
                line = content[i]
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*", "\"", "'")):
                    continue
                curr_indent = len(line) - len(line.lstrip())
                if curr_indent <= class_indent and not stripped.startswith("@"):
                    end = i
                    break
            count = end - class_start
            if count > 300:
                self.findings.append(
                    Finding(
                        title="God Object / God Class",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        file=file,
                        line=class_start,
                        description=f"Class '{current_class}' has {count} lines and may be a God Object",
                        evidence=f"Class spans lines {class_start}-{end}",
                        fix="Split this class into smaller, focused classes following Single Responsibility Principle",
                        category=Category.ARCHITECTURE,
                    )
                )

    def _detect_tight_coupling(self, file_info: FileInfo, content: list[str]) -> None:
        text = "\n".join(content)
        count = 0
        for pat in [re.compile(r"(?:import|require|from|use)\s+"), re.compile(r"(?:extends|implements|mixin)\s+")]:
            count += len(pat.findall(text))

        if count > 30:
            self.findings.append(
                Finding(
                    title="Tight Coupling",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.LOW,
                    file=file_info.rel_path,
                    line=1,
                    description=f"File has {count} import/dependency references suggesting tight coupling",
                    evidence=f"Found {count} dependency references",
                    fix="Consider using dependency injection and interface abstractions to reduce coupling",
                    category=Category.ARCHITECTURE,
                )
            )

    def _detect_dependency_violations(self) -> None:
        for file, deps in self.import_graph.items():
            lang = self.file_map.get(file, "")
            for dep in deps:
                dep_file = None
                for f, l in self.file_map.items():
                    if dep in f or f.startswith(dep):
                        dep_file = f
                        break
                if dep_file:
                    lang_a = lang
                    lang_b = self.file_map.get(dep_file, "")
                    if lang_a != lang_b and lang_a and lang_b:
                        self.findings.append(
                            Finding(
                                title="Cross-Language Dependency",
                                severity=Severity.INFO,
                                confidence=Confidence.LOW,
                                file=file,
                                line=1,
                                description=f"Cross-language dependency: {file} imports from {dep_file}",
                                evidence=f"{lang_a} -> {lang_b}",
                                fix="Review if cross-language dependencies are intentional and maintainable",
                                category=Category.ARCHITECTURE,
                            )
                        )

    def _detect_layer_violations(self) -> None:
        for file, deps in self.import_graph.items():
            for dep in deps:
                for layer_file, layer_lang in self.file_map.items():
                    if dep in layer_file or layer_file.startswith(dep):
                        file_parts = file.replace("\\", "/").split("/")
                        dep_parts = layer_file.replace("\\", "/").split("/")

                        if "utils" in dep_parts and "utils" not in file_parts:
                            continue

                        if "domain" in file_parts and "infrastructure" in dep_parts:
                            self.findings.append(
                                Finding(
                                    title="Layer Violation",
                                    severity=Severity.MEDIUM,
                                    confidence=Confidence.MEDIUM,
                                    file=file,
                                    line=1,
                                    description=f"Domain layer depends on infrastructure layer: {file} imports {layer_file}",
                                    evidence=f"Domain → Infrastructure dependency detected",
                                    fix="Apply Dependency Inversion Principle - domain should define interfaces, infrastructure implements them",
                                    category=Category.ARCHITECTURE,
                                )
                            )

    def finalize(self) -> list[Finding]:
        self._detect_dependency_violations()
        self._detect_layer_violations()
        return self.findings
