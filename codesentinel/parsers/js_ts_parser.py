from __future__ import annotations

import re
from typing import Any

from codesentinel.parsers.base import BaseParser


class JSTSparser(BaseParser):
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
            re.compile(r"import\s+(?:\w+\s*,?\s*)?\{?([^}]+)\}?\s+from\s+['\"](.+?)['\"]"),
            re.compile(r"import\s+['\"](.+?)['\"]"),
            re.compile(r"require\s*\(\s*['\"](.+?)['\"]\s*\)"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                if m.lastindex and m.lastindex >= 2:
                    imports.append(m.group(2))
                elif m.lastindex and m.lastindex >= 1:
                    imports.append(m.group(1))
        return imports

    def extract_functions(self, content: str) -> list[dict[str, Any]]:
        functions = []
        patterns = [
            re.compile(r"(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\("),
            re.compile(r"(?:export\s+)?(?:async\s+)?const\s+(\w+)\s*=\s*(?:async\s+)?\(.*?\)\s*=>"),
            re.compile(r"(?:export\s+)?(?:async\s+)?let\s+(\w+)\s*=\s*(?:async\s+)?\(.*?\)\s*=>"),
            re.compile(r"(?:export\s+)?(?:async\s+)?var\s+(\w+)\s*=\s*(?:async\s+)?\(.*?\)\s*=>"),
            re.compile(r"(?:export\s+)?class\s+(\w+)"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                line = content[: m.start()].count("\n") + 1
                functions.append({"name": m.group(1), "lineno": line})
        return functions

    def extract_classes(self, content: str) -> list[dict[str, Any]]:
        classes = []
        pat = re.compile(r"(?:export\s+)?class\s+(\w+)(?:\s+extends\s+(\w+))?")
        for m in pat.finditer(content):
            line = content[: m.start()].count("\n") + 1
            classes.append({
                "name": m.group(1),
                "lineno": line,
                "extends": m.group(2) or "",
                "methods": [],
            })
        return classes
