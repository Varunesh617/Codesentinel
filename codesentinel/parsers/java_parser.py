from __future__ import annotations

import re
from typing import Any

from codesentinel.parsers.base import BaseParser


class JavaParser(BaseParser):
    def parse(self, content: str, file_path: str) -> dict[str, Any]:
        return {
            "imports": self.extract_imports(content),
            "functions": self.extract_functions(content),
            "classes": self.extract_classes(content),
            "errors": [],
        }

    def extract_imports(self, content: str) -> list[str]:
        imports = []
        pat = re.compile(r"import\s+(?:static\s+)?([\w.]+(?:\.\*)?)\s*;")
        for m in pat.finditer(content):
            imports.append(m.group(1))
        return imports

    def extract_functions(self, content: str) -> list[dict[str, Any]]:
        functions = []
        patterns = [
            re.compile(r"(?:public|private|protected|static|\s)\s+(?:<\w+>)?\s*(\w+)\s*\([^)]*\)\s*(?:throws\s+\w+)?\s*\{"),
            re.compile(r"(?:public|private|protected)?\s*(?:static\s+)?(?:final\s+)?(?:<\w+>)?\s*(\w+)\s*\([^)]*\)\s*(?:throws\s+\w+)?\s*\{"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                line = content[:m.start()].count("\n") + 1
                func_name = m.group(1)
                if func_name and func_name not in ("if", "else", "for", "while", "switch", "catch", "synchronized"):
                    functions.append({"name": func_name, "lineno": line})
        return functions

    def extract_classes(self, content: str) -> list[dict[str, Any]]:
        classes = []
        pat = re.compile(r"(?:public\s+)?(?:abstract\s+)?(?:final\s+)?class\s+(\w+)(?:\s+extends\s+(\w+))?(?:\s+implements\s+([^{]+))?")
        for m in pat.finditer(content):
            line = content[:m.start()].count("\n") + 1
            classes.append({
                "name": m.group(1),
                "lineno": line,
                "extends": m.group(2) or "",
                "implements": [s.strip() for s in m.group(3).split(",")] if m.group(3) else [],
                "methods": [],
            })
        return classes
