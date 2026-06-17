from __future__ import annotations

import re
from typing import Any

from codesentinel.parsers.base import BaseParser


class CSharpParser(BaseParser):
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
            re.compile(r"using\s+(?:static\s+)?([\w.]+)\s*;"),
            re.compile(r"using\s+([\w.]+)\s*=\s*[\w.]+\s*;"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                imports.append(m.group(1))
        return imports

    def extract_functions(self, content: str) -> list[dict[str, Any]]:
        functions = []
        patterns = [
            re.compile(r"(?:public|private|protected|internal)\s+(?:static\s+)?(?:async\s+)?(?:virtual\s+)?(?:override\s+)?(?:new\s+)?(?:unsafe\s+)?(?:readonly\s+)?([\w<>\[\],\s]+)\s+(\w+)\s*\([^)]*\)\s*(?:where\s+\w+\s*:\s*\w+)?\s*\{"),
            re.compile(r"(?:public|private|protected|internal)\s+(?:static\s+)?(?:async\s+)?(?:partial\s+)?([\w<>\[\],\s]+)\s+(\w+)\s*\([^)]*\)\s*=>"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                line = content[:m.start()].count("\n") + 1
                return_type = m.group(1).strip()
                func_name = m.group(2).strip()
                if func_name and func_name not in ("if", "else", "for", "foreach", "while", "switch", "catch", "lock", "using"):
                    functions.append({"name": func_name, "lineno": line, "return_type": return_type})
        return functions

    def extract_classes(self, content: str) -> list[dict[str, Any]]:
        classes = []
        pat = re.compile(r"(?:public|private|protected|internal)\s+(?:static\s+)?(?:abstract\s+)?(?:sealed\s+)?(?:partial\s+)?(?:record\s+)?class\s+(\w+)(?:\s*:\s*([^{]+))?")
        for m in pat.finditer(content):
            line = content[:m.start()].count("\n") + 1
            bases = [s.strip() for s in m.group(2).split(",")] if m.group(2) else []
            classes.append({
                "name": m.group(1),
                "lineno": line,
                "bases": bases,
                "methods": [],
            })
        return classes
