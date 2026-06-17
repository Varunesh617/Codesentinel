from __future__ import annotations

import re
from typing import Any

from codesentinel.parsers.base import BaseParser


class PHPParser(BaseParser):
    def parse(self, content: str, file_path: str) -> dict[str, Any]:
        return {
            "imports": self.extract_imports(content),
            "functions": self.extract_functions(content),
            "classes": self.extract_classes(content),
            "errors": [],
        }

    def extract_imports(self, content: str) -> list[str]:
        imports = []
        patterns = [
            re.compile(r"use\s+([\w\\\\]+)(?:\s+as\s+\w+)?\s*;"),
            re.compile(r"require(?:_once)?\s+['\"](.+?)['\"]"),
            re.compile(r"include(?:_once)?\s+['\"](.+?)['\"]"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                imports.append(m.group(1))
        return imports

    def extract_functions(self, content: str) -> list[dict[str, Any]]:
        functions = []
        patterns = [
            re.compile(r"(?:public|private|protected)\s+(?:static\s+)?(?:function\s+)(\w+)\s*\("),
            re.compile(r"function\s+(\w+)\s*\("),
            re.compile(r"(?:public|private|protected)\s+(?:static\s+)?(?:function\s+)?&?\s*(\w+)\s*\("),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                line = content[:m.start()].count("\n") + 1
                func_name = m.group(1)
                if func_name and func_name not in ("if", "else", "for", "foreach", "while", "switch", "catch"):
                    functions.append({"name": func_name, "lineno": line})
        return functions

    def extract_classes(self, content: str) -> list[dict[str, Any]]:
        classes = []
        patterns = [
            re.compile(r"(?:abstract\s+)?(?:final\s+)?class\s+(\w+)(?:\s+extends\s+(\w+))?(?:\s+implements\s+([^{]+))?"),
            re.compile(r"interface\s+(\w+)(?:\s+extends\s+([^{]+))?"),
            re.compile(r"trait\s+(\w+)"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                line = content[:m.start()].count("\n") + 1
                classes.append({
                    "name": m.group(1),
                    "lineno": line,
                    "extends": m.group(2) or "",
                    "implements": [s.strip() for s in m.group(3).split(",")] if m.lastindex and m.lastindex >= 3 and m.group(3) else [],
                    "methods": [],
                })
        return classes
