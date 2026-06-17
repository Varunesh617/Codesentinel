from __future__ import annotations

import importlib
import inspect
from pathlib import Path
from typing import Any, Optional

from codesentinel.models.finding import Finding
from codesentinel.scanners.discovery import FileInfo
from codesentinel.utils.logger import logger


class BasePlugin:
    name: str = ""
    version: str = "1.0.0"
    description: str = ""

    def initialize(self) -> None:
        pass

    def analyze_file(self, file_info: FileInfo, content: list[str]) -> list[Finding]:
        return []

    def finalize(self) -> list[Finding]:
        return []


class PluginManager:
    def __init__(self, plugin_dirs: Optional[list[Path]] = None) -> None:
        self.plugin_dirs = plugin_dirs or []
        self.plugins: list[BasePlugin] = []
        self._loaded = False

    def discover_and_load(self) -> None:
        if self._loaded:
            return

        for plugin_dir in self.plugin_dirs:
            if not plugin_dir.exists():
                continue

            for py_file in plugin_dir.glob("*.py"):
                if py_file.name.startswith("_"):
                    continue

                try:
                    spec = importlib.util.spec_from_file_location(
                        f"codesentinel_plugin_{py_file.stem}", py_file
                    )
                    if spec and spec.loader:
                        module = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(module)

                        for name, obj in inspect.getmembers(module):
                            if (
                                inspect.isclass(obj)
                                and issubclass(obj, BasePlugin)
                                and obj is not BasePlugin
                            ):
                                instance = obj()
                                instance.initialize()
                                self.plugins.append(instance)
                                logger.info("Loaded plugin: %s v%s", instance.name, instance.version)
                except Exception as e:
                    logger.warning("Failed to load plugin %s: %s", py_file.name, e)

        self._loaded = True

    def run_analyze_file(self, file_info: FileInfo, content: list[str]) -> list[Finding]:
        findings = []
        for plugin in self.plugins:
            try:
                findings.extend(plugin.analyze_file(file_info, content))
            except Exception as e:
                logger.debug("Plugin %s analyze_file error: %s", plugin.name, e)
        return findings

    def run_finalize(self) -> list[Finding]:
        findings = []
        for plugin in self.plugins:
            try:
                findings.extend(plugin.finalize())
            except Exception as e:
                logger.debug("Plugin %s finalize error: %s", plugin.name, e)
        return findings
