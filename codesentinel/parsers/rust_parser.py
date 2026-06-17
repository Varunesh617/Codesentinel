from __future__ import annotations

import re
from typing import Any

from codesentinel.parsers.base import BaseParser


class RustParser(BaseParser):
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
            re.compile(r"use\s+(?:\w+(?:::\w+)*(?:\s*\{\s*[^}]*\s*\})?)\s*;"),
            re.compile(r"extern\s+crate\s+(\w+)"),
            re.compile(r"pub\s+(?:use|crate)\s+(\w+)"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                import_path = m.group(0)
                path_part = import_path.replace("pub ", "").replace("use ", "").replace("extern crate ", "").rstrip(";").strip()
                imports.append(path_part)
        return imports

    def extract_functions(self, content: str) -> list[dict[str, Any]]:
        functions = []
        patterns = [
            re.compile(r"(?:pub\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)\s*<[^>]*>\s*\("),
            re.compile(r"(?:pub\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)\s*\("),
            re.compile(r"(?:pub\s+)?(?:async\s+)?(?:unsafe\s+)?macro_rules!\s+(\w+)"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                line = content[:m.start()].count("\n") + 1
                func_name = m.group(1)
                functions.append({"name": func_name, "lineno": line})
        return functions

    def extract_classes(self, content: str) -> list[dict[str, Any]]:
        classes = []
        patterns = [
            re.compile(r"(?:pub\s+)?(?:struct|enum|trait|union)\s+(\w+)(?:\s*<[^>]*>)?(?:\s*:\s*([^{]+))?"),
            re.compile(r"(?:pub\s+)?type\s+(\w+)"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                line = content[:m.start()].count("\n") + 1
                classes.append({
                    "name": m.group(1),
                    "lineno": line,
                    "generics": "",
                    "bounds": m.group(2) if m.lastindex and m.lastindex >= 2 and m.group(2) else "",
                    "methods": [],
                })
        return classes
