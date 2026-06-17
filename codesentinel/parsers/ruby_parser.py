from __future__ import annotations

import re
from typing import Any

from codesentinel.parsers.base import BaseParser


class RubyParser(BaseParser):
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
            re.compile(r"require\s+['\"](.+?)['\"]"),
            re.compile(r"require_relative\s+['\"](.+?)['\"]"),
            re.compile(r"load\s+['\"](.+?)['\"]"),
            re.compile(r"autoload\s+(?::\w+\s+)?['\"](.+?)['\"]"),
            re.compile(r"gem\s+['\"](.+?)['\"]"),
            re.compile(r"include\s+(?:\w+(?:::\w+)*)"),
            re.compile(r"extend\s+(?:\w+(?:::\w+)*)"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                imports.append(m.group(1))
        return imports

    def extract_functions(self, content: str) -> list[dict[str, Any]]:
        functions = []
        patterns = [
            re.compile(r"(?:public|private|protected\s+)?def\s+(?:\w+\.|self\.)?(\w+)(?:\([^)]*\))?\s*(?:;|$)"),
            re.compile(r"define_method\s+(?::)?(\w+)"),
            re.compile(r"def\s+(?:\w+\.|self\.)?(\w+)(?:\s*\(|\s+|\s*;)"),
            re.compile(r"attr_(?:reader|writer|accessor)\s+(?::)?(\w+)"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                line = content[:m.start()].count("\n") + 1
                func_name = m.group(1)
                if func_name and func_name not in ("if", "else", "for", "while", "unless", "until", "case", "when", "begin", "rescue", "ensure"):
                    functions.append({"name": func_name, "lineno": line})
        return functions

    def extract_classes(self, content: str) -> list[dict[str, Any]]:
        classes = []
        patterns = [
            re.compile(r"class\s+(\w+(?:::\w+)*)(?:\s*<\s*(\w+(?:::\w+)*))?"),
            re.compile(r"module\s+(\w+(?:::\w+)*)"),
        ]
        for pat in patterns:
            for m in pat.finditer(content):
                line = content[:m.start()].count("\n") + 1
                classes.append({
                    "name": m.group(1),
                    "lineno": line,
                    "parent": m.group(2) if m.lastindex and m.lastindex >= 2 and m.group(2) else "",
                    "methods": [],
                })
        return classes
