from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from codesentinel.utils.gitignore import GitIgnoreMatcher
from codesentinel.utils.logger import logger


@dataclass
class FileInfo:
    path: Path
    rel_path: str
    extension: str
    size: int
    language: str
    lines: int = 0
    parsed_data: Optional[dict] = None
    _is_binary_cache: Optional[bool] = None

    @property
    def is_binary(self) -> bool:
        if self._is_binary_cache is not None:
            return self._is_binary_cache
        try:
            with self.path.open("rb") as f:
                chunk = f.read(8192)
            self._is_binary_cache = b"\0" in chunk
            return self._is_binary_cache
        except OSError:
            return True


LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".rs": "rust",
    ".cs": "csharp",
    ".vb": "vb",
    ".fs": "fsharp",
    ".php": "php",
    ".phtml": "php",
    ".php3": "php",
    ".php4": "php",
    ".php5": "php",
    ".phps": "php",
    ".rb": "ruby",
    ".erb": "ruby",
    ".rake": "ruby",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
    ".scala": "scala",
    ".sc": "scala",
    ".sql": "sql",
    ".r": "r",
    ".R": "r",
    ".lua": "lua",
    ".pl": "perl",
    ".pm": "perl",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".dart": "dart",
    ".ex": "elixir",
    ".exs": "elixir",
    ".clj": "clojure",
    ".cljs": "clojure",
    ".cljc": "clojure",
    ".elm": "elm",
    ".hs": "haskell",
    ".lhs": "haskell",
    ".erl": "erlang",
    ".hrl": "erlang",
    ".cr": "crystal",
    ".zig": "zig",
    ".nim": "nim",
    ".dockerfile": "docker",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".scss": "css",
    ".sass": "css",
    ".less": "css",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".md": "markdown",
    ".mdx": "markdown",
    ".toml": "toml",
}

SPECIAL_FILES: dict[str, str] = {
    "Dockerfile": "docker",
    "docker-compose.yml": "docker",
    "docker-compose.yaml": "docker",
    "Makefile": "make",
    "CMakeLists.txt": "cmake",
    "Gemfile": "ruby",
    "Gemfile.lock": "ruby",
    "Rakefile": "ruby",
    "Podfile": "ruby",
    "Podfile.lock": "ruby",
    "Cartfile": "swift",
    "build.gradle": "kotlin",
    "build.gradle.kts": "kotlin",
    "pom.xml": "java",
    "composer.json": "php",
    "composer.lock": "php",
    "Cargo.toml": "rust",
    "Cargo.lock": "rust",
    "go.mod": "go",
    "go.sum": "go",
    "mix.exs": "elixir",
    "project.clj": "clojure",
    "pubspec.yaml": "dart",
    "cabal.project": "haskell",
    "stack.yaml": "haskell",
    "rebar.config": "erlang",
    "shard.yml": "crystal",
    "build.zig": "zig",
    "build.zig.zon": "zig",
    ".env": "dotenv",
    ".env.example": "dotenv",
}


class RepoDiscovery:
    def __init__(self, root: Path, exclude: Optional[list[str]] = None) -> None:
        self.root = root.resolve()
        self.exclude = exclude or []
        self.gitignore = GitIgnoreMatcher(self.root)
        self.files: list[FileInfo] = []
        self.dirs: int = 0

    def scan(self) -> list[FileInfo]:
        logger.info("Scanning repository: %s", self.root)
        self.files.clear()
        self.dirs = 0

        for dirpath_str, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirpath = Path(dirpath_str)

            dirnames[:] = [
                d
                for d in dirnames
                if not d.startswith(".")
                and d not in {"node_modules", "__pycache__", ".git", "venv", ".venv", ".tox", "dist", "build", ".codesentinel_cache", "staticfiles", "reports"}
            ]

            rel_dirpath = str(dirpath.relative_to(self.root))
            for pattern in self.exclude:
                dirnames[:] = [
                    d for d in dirnames
                    if not (fnmatch.fnmatch(d, pattern)
                            or fnmatch.fnmatch(f"{rel_dirpath}/{d}".replace("\\", "/"), pattern))
                ]

            self.dirs += 1

            for filename in filenames:
                filepath = dirpath / filename
                try:
                    if self.gitignore.is_ignored(filepath):
                        continue
                except Exception:
                    continue

                rel_path = str(filepath.relative_to(self.root))
                extension = filepath.suffix.lower()
                language = LANGUAGE_MAP.get(extension, SPECIAL_FILES.get(filename, "unknown"))

                try:
                    stat = filepath.stat()
                    size = stat.st_size
                except OSError:
                    size = 0

                if size > 1_000_000:
                    continue

                fi = FileInfo(
                    path=filepath,
                    rel_path=rel_path,
                    extension=extension,
                    size=size,
                    language=language,
                )

                excluded = False
                for pattern in self.exclude:
                    if fnmatch.fnmatch(filename, pattern) or fnmatch.fnmatch(rel_path, pattern):
                        excluded = True
                        break
                if excluded:
                    continue

                if not fi.is_binary:
                    try:
                        with filepath.open("rb") as f:
                            fi.lines = sum(1 for _ in f)
                    except Exception:
                        fi.lines = 0

                self.files.append(fi)

        logger.info("Found %d files across %d directories", len(self.files), self.dirs)
        return self.files

    def detect_languages(self) -> dict[str, int]:
        langs: dict[str, int] = {}
        for f in self.files:
            lang = f.language
            langs[lang] = langs.get(lang, 0) + 1
        return langs

    def _read_file(self, path: Path, max_size: int = 65536) -> str:
        """Safely read a text file up to max_size bytes."""
        try:
            return path.read_text(encoding="utf-8", errors="replace")[:max_size]
        except Exception:
            return ""

    def _read_json_deps(self, path: Path) -> set[str]:
        """Extract dependency names from package.json."""
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            deps: set[str] = set()
            for key in ("dependencies", "devDependencies", "peerDependencies"):
                for pkg in data.get(key, {}):
                    deps.add(pkg)
            return deps
        except Exception:
            return set()

    def detect_frameworks(self) -> list[str]:
        """Detect project frameworks by reading dependency files."""
        frameworks = []

        has_package_json = any(f.rel_path == "package.json" for f in self.files)
        has_pyproject = any(f.rel_path == "pyproject.toml" for f in self.files)
        has_cargo = any(f.rel_path == "Cargo.toml" for f in self.files)
        has_go_mod = any(f.rel_path == "go.mod" for f in self.files)
        has_gemfile = any(f.rel_path == "Gemfile" for f in self.files)
        has_composer = any(f.rel_path == "composer.json" for f in self.files)
        has_build_gradle = any(f.rel_path.endswith("build.gradle") or f.rel_path.endswith("build.gradle.kts") for f in self.files)
        has_pom_xml = any(f.rel_path == "pom.xml" for f in self.files)
        has_manage_py = any(f.rel_path.endswith("manage.py") for f in self.files)

        # --- Node.js ---
        if has_package_json:
            frameworks.append("node")
            pkg = next(f for f in self.files if f.rel_path == "package.json")
            deps = self._read_json_deps(pkg.path)
            if "express" in deps:
                frameworks.append("express")
            if "@nestjs/core" in deps or "@nestjs/common" in deps:
                frameworks.append("nestjs")
            if "react" in deps:
                frameworks.append("react")
            if "vue" in deps or "nuxt" in deps:
                frameworks.append("vue")
                if "nuxt" in deps:
                    frameworks.append("nuxt")
            if "next" in deps:
                frameworks.append("nextjs")

        # --- Python ---
        if has_pyproject:
            frameworks.append("python")
            # Try to read pyproject.toml's project.dependencies
            content = self._read_file(
                next(f for f in self.files if f.rel_path == "pyproject.toml").path
            )
            if re.search(r'django[\s"\'=]', content, re.IGNORECASE):
                frameworks.append("django")
            if re.search(r'flask[\s"\'=]', content, re.IGNORECASE):
                frameworks.append("flask")
            if re.search(r'fastapi[\s"\'=]', content, re.IGNORECASE):
                frameworks.append("fastapi")

        # --- Python requirements.txt ---
        for fi in self.files:
            if fi.rel_path.endswith("requirements.txt"):
                content = self._read_file(fi.path)
                if re.search(r'^django\b', content, re.IGNORECASE | re.MULTILINE):
                    frameworks.append("django")
                if re.search(r'^flask\b', content, re.IGNORECASE | re.MULTILINE):
                    frameworks.append("flask")
                if re.search(r'^fastapi\b', content, re.IGNORECASE | re.MULTILINE):
                    frameworks.append("fastapi")

        if has_manage_py and "django" not in frameworks:
            frameworks.append("django")

        # --- Rust ---
        if has_cargo:
            frameworks.append("rust")
            content = self._read_file(
                next(f for f in self.files if f.rel_path == "Cargo.toml").path
            )
            if "actix" in content.lower():
                frameworks.append("actix")
            if "rocket" in content.lower():
                frameworks.append("rocket")

        # --- Go ---
        if has_go_mod:
            frameworks.append("go")
            content = self._read_file(
                next(f for f in self.files if f.rel_path == "go.mod").path
            )
            if re.search(r'gin\b', content, re.IGNORECASE):
                frameworks.append("gin")
            if re.search(r'echo\b', content, re.IGNORECASE):
                frameworks.append("echo")
            if re.search(r'fiber\b', content, re.IGNORECASE):
                frameworks.append("fiber")

        # --- Ruby ---
        if has_gemfile:
            frameworks.append("ruby")
            content = self._read_file(
                next(f for f in self.files if f.rel_path == "Gemfile").path
            )
            if "rails" in content.lower():
                frameworks.append("rails")

        # --- PHP ---
        if has_composer:
            frameworks.append("php")
            content = self._read_json_deps(
                next(f for f in self.files if f.rel_path == "composer.json").path
            )
            if "laravel/framework" in content:
                frameworks.append("laravel")

        # --- Java ---
        if has_pom_xml:
            frameworks.append("java")
            content = self._read_file(
                next(f for f in self.files if f.rel_path == "pom.xml").path
            )
            if "spring-boot" in content.lower():
                frameworks.append("spring")

        if has_build_gradle:
            if "java" not in frameworks:
                frameworks.append("java")
            for fi in self.files:
                if fi.rel_path.endswith("build.gradle") or fi.rel_path.endswith("build.gradle.kts"):
                    content = self._read_file(fi.path)
                    if "spring-boot" in content.lower() and "spring" not in frameworks:
                        frameworks.append("spring")

        # --- .NET ---
        csproj_files = [f for f in self.files if f.extension == ".csproj"]
        if csproj_files:
            frameworks.append("dotnet")
            for fi in csproj_files:
                content = self._read_file(fi.path)
                if "Microsoft.AspNetCore" in content:
                    frameworks.append("aspnet")
                    break

        return frameworks
