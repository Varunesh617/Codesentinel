from __future__ import annotations

import re
from typing import Optional

from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.scanners.discovery import FileInfo
from codesentinel.utils.logger import logger


class QualityDetector:
    languages: Optional[set[str]] = None

    def __init__(self, name: str, description: str, severity: Severity) -> None:
        self.name = name
        self.description = description
        self.severity = severity

    def analyze(self, content: list[str], file: str) -> list[Finding]:
        return []


class DeadCodeDetector(QualityDetector):
    languages = {"python", "javascript", "typescript", "java", "go", "rust", "csharp", "php", "ruby", "kotlin", "swift", "scala", "perl", "dart", "cpp"}

    def __init__(self) -> None:
        super().__init__(
            "Dead Code",
            "Unreachable or unused code detected",
            Severity.MEDIUM,
        )

    def analyze(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        patterns = [
            (r"if\s+False\s*:", "Unreachable branch (if False)"),
            (r"if\s+0\s*:", "Unreachable branch (if 0)"),
        ]
        text = "\n".join(content)
        for pat, desc in patterns:
            for m in re.finditer(pat, text, re.MULTILINE):
                line_num = text[:m.start()].count("\n") + 1
                findings.append(
                    Finding(
                        title=self.name,
                        severity=self.severity,
                        confidence=Confidence.MEDIUM,
                        file=file,
                        line=line_num,
                        description=f"{self.description}: {desc}",
                        evidence=content[line_num - 1][:200],
                        fix="Remove unreachable code or restructure logic",
                        category=Category.CODE_QUALITY,
                    )
                )
        return findings


class DuplicateCodeDetector(QualityDetector):
    def __init__(self, min_block: int = 5) -> None:
        super().__init__(
            "Duplicate Code",
            "Similar or duplicate code blocks detected",
            Severity.MEDIUM,
        )
        self.min_block = min_block

    def _normalize(self, line: str) -> str:
        return re.sub(r"\s+", "", line.strip())

    def analyze(self, content: list[str], file: str) -> list[Finding]:
        # Skip auto-generated or boilerplate files
        if re.search(
            r"(^|[/\\])(migrations[/\\]|models_auto\.py$|init_db\.sql$|.*\.css$)",
            file,
        ):
            return []

        findings = []
        seen: dict[str, list[int]] = {}

        for i in range(len(content) - self.min_block + 1):
            block_hash = hash(tuple(self._normalize(content[i + j]) for j in range(self.min_block)))
            if block_hash not in seen:
                seen[block_hash] = []
            seen[block_hash].append(i + 1)

        for block_hash, lines in seen.items():
            if len(lines) > 1:
                findings.append(
                    Finding(
                        title=self.name,
                        severity=self.severity,
                        confidence=Confidence.MEDIUM,
                        file=file,
                        line=lines[0],
                        description=f"Duplicate code block found (appears {len(lines)} times)",
                        evidence=f"Lines: {lines}",
                        fix="Extract duplicated logic into a shared function or module",
                        category=Category.CODE_QUALITY,
                    )
                )
        return findings[:10]


class ExcessComplexityDetector(QualityDetector):
    def __init__(self) -> None:
        super().__init__(
            "Excessive Complexity",
            "Function or method has excessive cyclomatic complexity",
            Severity.MEDIUM,
        )

    def analyze(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        complexity = 0
        current_func = ""
        start_line = 0
        in_func = False
        func_pattern = re.compile(r"def\s+(\w+)|function\s+(\w+)|(\w+)\s*\(.*\)\s*\{")

        for i, line in enumerate(content):
            stripped = line.strip()

            func_match = func_pattern.search(stripped)
            if func_match:
                if in_func and complexity > 10:
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.HIGH,
                            file=file,
                            line=start_line,
                            description=f"Function '{current_func}' has complexity {complexity}",
                            evidence=f"Complexity score: {complexity} (threshold: 10)",
                            fix="Refactor function into smaller, focused functions. Reduce branching and loops",
                            category=Category.CODE_QUALITY,
                        )
                    )
                current_func = next(g for g in func_match.groups() if g) or ""
                start_line = i + 1
                complexity = 1
                in_func = True

            if in_func:
                if re.search(r"\b(if|elif|else|for|while|and|or|except|case|catch)\b", stripped):
                    complexity += 1

            if in_func and (i == len(content) - 1 or (content[i + 1].strip() and not content[i + 1].startswith(" ") and not content[i + 1].startswith("\t"))):
                if in_func and complexity > 10:
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.HIGH,
                            file=file,
                            line=start_line,
                            description=f"Function '{current_func}' has complexity {complexity}",
                            evidence=f"Complexity score: {complexity} (threshold: 10)",
                            fix="Refactor function into smaller, focused functions",
                            category=Category.CODE_QUALITY,
                        )
                    )
                in_func = False

        return findings[:10]


class LargeFunctionDetector(QualityDetector):
    def __init__(self) -> None:
        super().__init__(
            "Large Function/Class",
            "Function or class exceeds recommended size limits",
            Severity.LOW,
        )

    def analyze(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        # React components naturally grow; higher threshold for JS/TS
        line_limit = 100 if file.lower().endswith((".js", ".jsx", ".ts", ".tsx")) else 60
        func_pattern = re.compile(r"(?:def\s+\w+|class\s+\w+|function\s+\w+)")
        start_line = 0
        current_name = ""
        is_func = False
        brace_count = 0

        for i, line in enumerate(content):
            if func_pattern.search(line):
                if is_func and (i - start_line) > line_limit:
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.HIGH,
                            file=file,
                            line=start_line,
                            description=f"'{current_name}' is {(i - start_line)} lines long",
                            evidence=f"Lines: {start_line}-{i} ({i - start_line} lines)",
                            fix=f"Consider breaking '{current_name}' into smaller units",
                            category=Category.CODE_QUALITY,
                        )
                    )
                current_name = line.strip()
                start_line = i
                is_func = True

            if "{" in line:
                brace_count += 1
            if "}" in line:
                brace_count -= 1
            if is_func and brace_count == 0 and i > start_line and line.strip() == "":
                pass

        if is_func and (len(content) - start_line) > line_limit:
            findings.append(
                Finding(
                    title=self.name,
                    severity=self.severity,
                    confidence=Confidence.HIGH,
                    file=file,
                    line=start_line,
                    description=f"'{current_name}' is {(len(content) - start_line)} lines long",
                    evidence=f"Lines: {start_line}-{len(content)} ({len(content) - start_line} lines)",
                    fix=f"Consider breaking '{current_name}' into smaller units",
                    category=Category.CODE_QUALITY,
                )
            )

        return findings[:10]
        start_line = 0
        current_name = ""
        is_func = False
        brace_count = 0

        for i, line in enumerate(content):
            if func_pattern.search(line):
                if is_func and (i - start_line) > 60:
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.HIGH,
                            file=file,
                            line=start_line,
                            description=f"'{current_name}' is {(i - start_line)} lines long",
                            evidence=f"Lines: {start_line}-{i} ({i - start_line} lines)",
                            fix=f"Consider breaking '{current_name}' into smaller units",
                            category=Category.CODE_QUALITY,
                        )
                    )
                current_name = line.strip()
                start_line = i
                is_func = True

            if "{" in line:
                brace_count += 1
            if "}" in line:
                brace_count -= 1
            if is_func and brace_count == 0 and i > start_line and line.strip() == "":
                pass

        if is_func and (len(content) - start_line) > 60:
            findings.append(
                Finding(
                    title=self.name,
                    severity=self.severity,
                    confidence=Confidence.HIGH,
                    file=file,
                    line=start_line,
                    description=f"'{current_name}' is {(len(content) - start_line)} lines long",
                    evidence=f"Lines: {start_line}-{len(content)} ({len(content) - start_line} lines)",
                    fix=f"Consider breaking '{current_name}' into smaller units",
                    category=Category.CODE_QUALITY,
                )
            )

        return findings[:10]


class UnusedImportDetector(QualityDetector):
    languages = {"python", "javascript", "typescript", "java", "go", "rust", "csharp", "php", "ruby", "kotlin", "swift", "scala", "dart"}

    def __init__(self) -> None:
        super().__init__(
            "Unused Import",
            "Import statement may be unused in the module",
            Severity.LOW,
        )

    def analyze(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        import_pattern = re.compile(
            r"(?:import\s+(\w+)|from\s+(\w+(?:\.\w+)*)\s+import\s+(\w+(?:\s*,\s*\w+)*)|"
            r"using\s+(?:static\s+)?([\w.]+)\s*;|"
            r"use\s+([\w\\\\]+)(?:\s+as\s+\w+)?\s*;|"
            r"require\s+['\"](.+?)['\"])"
        )

        text = "\n".join(content)
        for i, line in enumerate(content):
            m = import_pattern.match(line.strip())
            if m:
                module = m.group(1) or m.group(2) or m.group(4) or m.group(5) or m.group(6)
                names = m.group(3) if m.group(3) else module
                if module and module not in {"os", "sys", "re", "json", "typing", "__future__", "pathlib", "abc", "System", "System.Collections.Generic", "System.Linq", "Microsoft"}:
                    import_name = module.split(".")[0].split("::")[0].split("\\")[0]
                    used = re.search(rf"\b{re.escape(import_name)}\b", text) is not None
                    if not used:
                        findings.append(
                            Finding(
                                title=self.name,
                                severity=self.severity,
                                confidence=Confidence.LOW,
                                file=file,
                                line=i + 1,
                                description=f"Import '{module}' may be unused",
                                evidence=line.strip()[:200],
                                fix="Remove unused import or add usage",
                                category=Category.CODE_QUALITY,
                            )
                        )
        return findings


class MissingErrorHandlingDetector(QualityDetector):
    languages = {"python", "javascript", "typescript", "java", "go", "rust", "csharp", "php", "ruby", "kotlin", "swift", "dart", "cpp"}

    def __init__(self) -> None:
        super().__init__(
            "Missing Error Handling",
            "Code block missing try/except or error handling",
            Severity.MEDIUM,
        )

    def analyze(self, content: list[str], file: str) -> list[Finding]:
        # Skip test files — assertions are the expected error handling mechanism
        if re.search(r"(^|[/\\])(test_|tests?\b)", file):
            return []

        findings = []
        ext = file.lower().rsplit(".", 1)[-1] if "." in file else ""

        patterns: list[tuple[str, str]] = [
            (r"(?:open|read_text|write_text)\s*\(", "File operation without error handling"),
            (r"\.json\s*\(\)", "JSON parsing without error handling"),
            (r"(?:\.post|\.put)\s*\(", "HTTP request without error handling"),
        ]

        text = "\n".join(content)

        try_regions: list[tuple[int, int]] = []
        try_stack: list[int] = []
        for i, line in enumerate(content):
            stripped = line.strip()
            if re.search(r"\btry\s*(?::|\{)", stripped):
                try_stack.append(i)
            elif try_stack and (
                re.search(r"\b(?:except|finally)\s*:", stripped)
                or re.search(r"\}\s*(?:catch|finally)\s*", stripped)
            ):
                try_regions.append((try_stack.pop(), i))

        def in_try_region(line_num: int) -> bool:
            for start, end in try_regions:
                if start <= line_num <= end:
                    return True
            return False

        for pat, desc in patterns:
            for m in re.finditer(pat, text):
                line_num = text[:m.start()].count("\n") + 1
                if in_try_region(line_num - 1):
                    continue
                line_text = content[line_num - 1].strip()

                if "open(" in line_text:
                    if ext == "py" and re.match(r"\s*with\s+.*open\s*\(", line_text):
                        continue
                    if re.search(r"\bwindow\.open\s*\(", line_text):
                        continue

                findings.append(
                    Finding(
                        title=self.name,
                        severity=self.severity,
                        confidence=Confidence.LOW,
                        file=file,
                        line=line_num,
                        description=desc,
                        evidence=content[line_num - 1][:200],
                        fix="Wrap in try/except block to handle potential errors gracefully",
                        category=Category.CODE_QUALITY,
                    )
                )

        return findings[:10]


class ExcessiveNestingDetector(QualityDetector):
    def __init__(self) -> None:
        super().__init__(
            "Excessive Nesting",
            "Code block has excessive nesting depth",
            Severity.LOW,
        )

    def analyze(self, content: list[str], file: str) -> list[Finding]:
        # Skip test files — nesting comes from test data setup
        if re.search(r"(^|[/\\])(test_|tests?\b)", file):
            return []

        findings = []
        current_depth = 0
        # JSX/TSX indentation reflects component hierarchy, not logical nesting
        threshold = 6 if file.lower().endswith((".js", ".jsx", ".ts", ".tsx")) else 4

        for i, line in enumerate(content):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            indent = len(line) - len(line.lstrip())
            depth = indent // 4

            if depth > current_depth and depth > threshold:
                findings.append(
                    Finding(
                        title=self.name,
                        severity=self.severity,
                        confidence=Confidence.MEDIUM,
                        file=file,
                        line=i + 1,
                        description=f"Nesting depth of {depth} at line {i + 1}",
                        evidence=stripped[:200],
                        fix="Reduce nesting by extracting logic into separate functions or using guard clauses",
                        category=Category.CODE_QUALITY,
                    )
                )
                return findings[:5]

            current_depth = depth

        return findings[:5]


class QualityAnalyzer:
    def __init__(self) -> None:
        self.detectors: list[QualityDetector] = [
            DeadCodeDetector(),
            DuplicateCodeDetector(),
            ExcessComplexityDetector(),
            LargeFunctionDetector(),
            UnusedImportDetector(),
            MissingErrorHandlingDetector(),
            ExcessiveNestingDetector(),
        ]

    def analyze(self, file_info: FileInfo) -> list[Finding]:
        # Skip auto-generated or boilerplate files for all quality detectors
        if re.search(
            r"(^|[/\\])(migrations[/\\]|models_auto\.py$|init_db\.sql$|.*\.css$)",
            file_info.rel_path,
        ):
            return []

        findings = []
        try:
            content = file_info.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return findings

        for detector in self.detectors:
            if detector.languages is not None and file_info.language not in detector.languages:
                continue
            try:
                findings.extend(detector.analyze(content, file_info.rel_path))
            except Exception as e:
                logger.debug("Quality detector %s failed on %s: %s", detector.name, file_info.rel_path, e)

        return findings
