from __future__ import annotations

import ast
from typing import Any

from codesentinel.parsers.base import BaseParser


class PythonParser(BaseParser):
    def parse(self, content: str, file_path: str) -> dict[str, Any]:
        try:
            tree = ast.parse(content, filename=file_path)
        except SyntaxError:
            return {"imports": [], "functions": [], "classes": [], "errors": ["syntax_error"]}

        return {
            "imports": self.extract_imports(content),
            "functions": self.extract_functions(content),
            "classes": self.extract_classes(content),
            "errors": [],
        }

    def extract_imports(self, content: str) -> list[str]:
        imports = []
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return imports

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.append(node.module)
        return imports

    def extract_functions(self, content: str) -> list[dict[str, Any]]:
        functions = []
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return functions

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                functions.append({
                    "name": node.name,
                    "lineno": node.lineno,
                    "end_lineno": getattr(node, "end_lineno", node.lineno),
                    "args": [arg.arg for arg in node.args.args],
                    "decorators": [d.id if isinstance(d, ast.Name) else "" for d in node.decorator_list],
                })
        return functions

    def extract_classes(self, content: str) -> list[dict[str, Any]]:
        classes = []
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return classes

        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                methods = []
                bases = [b.id if isinstance(b, ast.Name) else "" for b in node.bases]
                for item in node.body:
                    if isinstance(item, ast.FunctionDef):
                        methods.append({
                            "name": item.name,
                            "lineno": item.lineno,
                        })
                classes.append({
                    "name": node.name,
                    "lineno": node.lineno,
                    "bases": bases,
                    "methods": methods,
                })
        return classes
