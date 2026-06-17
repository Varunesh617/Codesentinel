import pytest

from codesentinel.parsers.python_parser import PythonParser
from codesentinel.parsers.js_ts_parser import JSTSparser
from codesentinel.parsers.go_parser import GoParser


class TestPythonParser:
    def test_extract_imports(self):
        parser = PythonParser()
        imports = parser.extract_imports("import os\nimport sys\nfrom pathlib import Path\n")
        assert "os" in imports
        assert "sys" in imports
        assert "pathlib" in imports

    def test_extract_functions(self):
        parser = PythonParser()
        code = """
def foo(a, b):
    return a + b

def bar():
    pass
"""
        funcs = parser.extract_functions(code)
        names = [f["name"] for f in funcs]
        assert "foo" in names
        assert "bar" in names

    def test_extract_classes(self):
        parser = PythonParser()
        code = """
class Animal:
    def speak(self):
        pass

class Dog(Animal):
    def bark(self):
        pass
"""
        classes = parser.extract_classes(code)
        names = [c["name"] for c in classes]
        assert "Animal" in names
        assert "Dog" in names

    def test_syntax_error_graceful(self):
        parser = PythonParser()
        result = parser.parse("this is not valid python @@@", "bad.py")
        assert "errors" in result


class TestJSTSparser:
    def test_extract_imports_esm(self):
        parser = JSTSparser()
        imports = parser.extract_imports('import React from "react"\nimport { useState } from "react"\n')
        assert "react" in imports

    def test_extract_imports_require(self):
        parser = JSTSparser()
        imports = parser.extract_imports('const fs = require("fs")\n')
        assert "fs" in imports

    def test_extract_functions(self):
        parser = JSTSparser()
        funcs = parser.extract_functions("function hello() {}\nconst world = () => {}\n")
        assert len(funcs) >= 1

    def test_extract_classes(self):
        parser = JSTSparser()
        classes = parser.extract_classes("class MyClass extends Base {}")
        assert len(classes) >= 1
        assert classes[0]["name"] == "MyClass"
        assert classes[0]["extends"] == "Base"


class TestGoParser:
    def test_extract_imports(self):
        parser = GoParser()
        imports = parser.extract_imports('import "fmt"\nimport "os"\n')
        assert "fmt" in imports
        assert "os" in imports

    def test_extract_imports_grouped(self):
        parser = GoParser()
        code = """import (
    "fmt"
    "net/http"
)"""
        imports = parser.extract_imports(code)
        assert "fmt" in imports
        assert "net/http" in imports

    def test_extract_functions(self):
        parser = GoParser()
        funcs = parser.extract_functions("func main() {}\nfunc hello(name string) {}\n")
        assert len(funcs) == 2

    def test_extract_structs(self):
        parser = GoParser()
        classes = parser.extract_classes("type Person struct {\n    Name string\n}")
        assert len(classes) >= 1
        assert classes[0]["name"] == "Person"
