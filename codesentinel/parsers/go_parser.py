from __future__ import annotations

import re
from typing import Any

from codesentinel.parsers.base import BaseParser


class GoParser(BaseParser):
    def parse(self, content: str, file_path: str) -> dict[str, Any]:
        return {
            "imports": self.extract_imports(content),
            "functions": self.extract_functions(content),
            "classes": self.extract_classes(content),
            "errors": [],
        }

    def extract_imports(self, content: str) -> list[str]:
        imports = []
        single = re.findall(r'import\s+"(.+?)"', content)
        imports.extend(single)

        multi = re.findall(r"import\s+\(([^)]+)\)", content, re.DOTALL)
        for block in multi:
            lines = re.findall(r'"(.+?)"', block)
            imports.extend(lines)

        return imports

    def extract_functions(self, content: str) -> list[dict[str, Any]]:
        functions = []
        pat = re.compile(r"func\s+(?:\([^)]+\)\s+)?(\w+)\s*\(")
        for m in pat.finditer(content):
            line = content[: m.start()].count("\n") + 1
            functions.append({"name": m.group(1), "lineno": line})
        return functions

    def extract_classes(self, content: str) -> list[dict[str, Any]]:
        classes = []
        pat = re.compile(r"type\s+(\w+)\s+struct")
        for m in pat.finditer(content):
            line = content[: m.start()].count("\n") + 1
            classes.append({"name": m.group(1), "lineno": line, "methods": []})
        return classes
