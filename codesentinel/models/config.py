from __future__ import annotations

from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field


class LangConfig(BaseModel):
    severity_threshold: Optional[str] = None
    exclude: list[str] = Field(default_factory=list)


class ProfileConfig(BaseModel):
    severity_threshold: Optional[str] = None
    skip_categories: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    threads: Optional[int] = None
    incremental: Optional[bool] = None
    language_overrides: dict[str, LangConfig] = Field(default_factory=dict)
    secret_patterns: dict[str, str] = Field(default_factory=dict)
    plugin_dirs: list[str] = Field(default_factory=list)


class ScanConfig(BaseModel):
    path: Path = Field(default=Path("."))
    exclude: list[str] = Field(default_factory=list)
    skip_categories: list[str] = Field(default_factory=list)
    severity: Optional[str] = None
    threads: int = 4
    incremental: bool = False
    json_output: bool = False
    html_output: bool = False
    strict: bool = False
    verbose: bool = False
    baseline: Optional[Path] = None
    fix: bool = False
    diff: bool = False
    diff_branch: str = "HEAD"
    interactive: bool = False
    ai_provider: str = ""
    ai_model: str = ""
    ai_api_key: str = ""
    ai_base_url: str = ""
    debug: bool = False
    full_debug: bool = False
    force_rescan: bool = False
    cloud_providers: list[str] = Field(default_factory=list)
    report_dir: Optional[str] = None
    no_commit: bool = False
    use_osv: bool = True
    ai_fast_provider: str = ""
    ai_fast_model: str = ""
    profile: str = ""
    arch_only: bool = False


class FixConfig(BaseModel):
    enabled: bool = False
    provider: str = "ollama"
    model: str = ""
    api_key: str = ""
    host: str = "http://localhost:11434"
    base_url: str = ""
    api_type: str = "compatible"
    max_attempts: int = 1
    interactive: bool = False
    fast_provider: str = ""
    fast_model: str = ""
    max_concurrent: int = 0


class Config(BaseModel):
    severity_threshold: str = "low"
    skip_categories: list[str] = Field(default_factory=list)
    threads: int = 4
    incremental: bool = False
    exclude: list[str] = Field(default_factory=list)
    max_file_size: int = 1_000_000
    cache_dir: str = ".codesentinel_cache"
    report_dir: str = "reports"
    supported_extensions: dict[str, list[str]] = Field(
        default_factory=lambda: {
            "python": [".py", ".pyw"],
            "javascript": [".js", ".jsx", ".mjs"],
            "typescript": [".ts", ".tsx"],
            "go": [".go"],
            "java": [".java"],
            "rust": [".rs"],
            "csharp": [".cs"],
            "php": [".php", ".phtml", ".php3", ".php4", ".php5", ".phps"],
            "ruby": [".rb", ".erb", ".rake"],
            "kotlin": [".kt", ".kts"],
            "swift": [".swift"],
            "scala": [".scala", ".sc"],
            "sql": [".sql"],
            "perl": [".pl", ".pm"],
            "lua": [".lua"],
            "r": [".r", ".R"],
            "dart": [".dart"],
            "elixir": [".ex", ".exs"],
            "clojure": [".clj", ".cljs", ".cljc"],
            "haskell": [".hs", ".lhs"],
            "erlang": [".erl", ".hrl"],
            "c": [".c", ".h"],
            "cpp": [".cpp", ".cxx", ".cc", ".hpp", ".hh", ".hxx"],
            "crystal": [".cr"],
            "zig": [".zig"],
            "nim": [".nim"],
            "html": [".html", ".htm"],
            "css": [".css", ".scss", ".sass", ".less"],
            "yaml": [".yaml", ".yml"],
            "docker": ["Dockerfile", "docker-compose.yml"],
            "markdown": [".md", ".mdx"],
            "json": [".json"],
            "toml": [".toml"],
        }
    )
    language_overrides: dict[str, LangConfig] = Field(default_factory=dict)
    secret_patterns: dict[str, str] = Field(default_factory=dict)
    plugin_dirs: list[str] = Field(default_factory=lambda: [".codesentinel/plugins"])
    fix: FixConfig = Field(default_factory=FixConfig)
    diff_enabled: bool = False
    diff_branch: str = "HEAD"
    interactive_mode: bool = False
    debug: bool = False
    profile: dict[str, ProfileConfig] = Field(default_factory=dict)

    @classmethod
    def load(cls, path: Optional[Path] = None, profile_name: str = "") -> Config:
        import tomllib

        if path is None:
            path = Path("pyproject.toml")
        if path.exists():
            with path.open("rb") as f:
                data = tomllib.load(f)
            tool_config = data.get("tool", {}).get("codesentinel", {})
            cfg = cls(**tool_config)

            if profile_name and profile_name in tool_config.get("profile", {}):
                prof = ProfileConfig(**tool_config["profile"][profile_name])
                cfg._apply_profile(prof)

            return cfg
        return cls()

    def _apply_profile(self, prof: ProfileConfig) -> None:
        if prof.severity_threshold is not None:
            self.severity_threshold = prof.severity_threshold
        if prof.exclude:
            self.exclude = list(set(self.exclude + prof.exclude))
        if prof.skip_categories:
            self.skip_categories = list(set(self.skip_categories + prof.skip_categories))
        if prof.threads is not None:
            self.threads = prof.threads
        if prof.incremental is not None:
            self.incremental = prof.incremental
        if prof.secret_patterns:
            self.secret_patterns.update(prof.secret_patterns)
        if prof.plugin_dirs:
            self.plugin_dirs = list(set(self.plugin_dirs + prof.plugin_dirs))
        self.language_overrides = prof.language_overrides

    def get_lang_severity(self, language: str) -> Optional[str]:
        overrides = getattr(self, "language_overrides", {})
        if language in overrides:
            return overrides[language].severity_threshold
        return None
