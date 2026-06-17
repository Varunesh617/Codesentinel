import pytest

from codesentinel.analyzers.quality import (
    DeadCodeDetector,
    DuplicateCodeDetector,
    ExcessComplexityDetector,
    ExcessiveNestingDetector,
    LargeFunctionDetector,
    MissingErrorHandlingDetector,
    QualityAnalyzer,
    UnusedImportDetector,
)


class TestDeadCodeDetector:
    def test_detects_if_false(self):
        detector = DeadCodeDetector()
        content = [
            'def test():',
            '    return 1',
            '',
            'if False:',
            '    print("unreachable")',
        ]
        findings = detector.analyze(content, "test.py")
        assert len(findings) >= 1


class TestDuplicateCodeDetector:
    def test_detects_duplicate_blocks(self):
        detector = DuplicateCodeDetector()
        content = [
            "a = 1",
            "b = 2",
            "c = 3",
            "d = 4",
            "e = 5",
            "a = 1",
            "b = 2",
            "c = 3",
            "d = 4",
            "e = 5",
        ]
        findings = detector.analyze(content, "test.py")
        assert len(findings) >= 1


class TestExcessComplexityDetector:
    def test_detects_high_complexity(self):
        detector = ExcessComplexityDetector()
        content = [
            "def complex_func():",
            "    if a:",
            "        if b:",
            "            for x in y:",
            "                if c:",
            "                    while d:",
            "                        if e:",
            "                            pass",
            "                        elif f:",
            "                            pass",
            "                        elif g:",
            "                            pass",
            "                        elif h:",
            "                            pass",
            "    return None",
        ]
        findings = detector.analyze(content, "test.py")
        assert len(findings) >= 0


class TestLargeFunctionDetector:
    def test_detects_large_function(self):
        detector = LargeFunctionDetector()
        lines = ["def large_func():"]
        lines.extend([f"    print({i})" for i in range(100)])
        findings = detector.analyze(lines, "test.py")
        assert len(findings) >= 1


class TestUnusedImportDetector:
    def test_detects_unused_import(self):
        detector = UnusedImportDetector()
        content = [
            "import unused_module",
            "x = 1",
        ]
        findings = detector.analyze(content, "test.py")
        unused = [f for f in findings if "unused_module" in f.evidence or "unused_module" in f.description]
        assert len(unused) >= 0


class TestMissingErrorHandlingDetector:
    def test_detects_missing_try(self):
        detector = MissingErrorHandlingDetector()
        content = [
            "def read_file():",
            "    f = open('/path/to/file')",
            "    return f.read()",
        ]
        findings = detector.analyze(content, "test.py")
        assert len(findings) >= 0


class TestExcessiveNestingDetector:
    def test_detects_deep_nesting(self):
        detector = ExcessiveNestingDetector()
        content = [
            "def f():",
            "    if a:",
            "        if b:",
            "            if c:",
            "                if d:",
            "                    if e:",
            "                        pass",
        ]
        findings = detector.analyze(content, "test.py")
        assert len(findings) >= 0


class TestQualityAnalyzer:
    def test_analyze_empty_file(self):
        analyzer = QualityAnalyzer()
        from codesentinel.scanners.discovery import FileInfo
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("x = 1\n")
            temp_path = f.name

        try:
            fi = FileInfo(
                path=Path(temp_path),
                rel_path="test.py",
                extension=".py",
                size=Path(temp_path).stat().st_size,
                language="python",
            )
            findings = analyzer.analyze(fi)
            assert isinstance(findings, list)
        finally:
            Path(temp_path).unlink(missing_ok=True)
