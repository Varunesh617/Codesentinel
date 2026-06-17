from __future__ import annotations

import os

from codesentinel.fix.providers.base import FixProvider
from codesentinel.fix.providers.openai import OpenAIProvider
from codesentinel.fix.providers.anthropic import AnthropicProvider
from codesentinel.models.finding import Finding
from codesentinel.utils.logger import logger


class CustomProvider(FixProvider):
    """Wrap any OpenAI-compatible or Anthropic-compatible API.

    Supports:
    - OpenAI SDK compatibility (vLLM, Ollama openai compat mode, Together, Groq, etc.)
    - Anthropic SDK compatibility
    """

    name = "custom"

    def __init__(
        self,
        model: str = "",
        api_key: str = "",
        base_url: str = "",
        api_type: str = "compatible",
    ) -> None:
        self.model = model
        self.api_key = api_key or os.environ.get("CUSTOM_API_KEY", "")
        self.base_url = base_url.rstrip("/")
        self.api_type = api_type
        self._provider: FixProvider | None = None
        self._init_provider()

    def _init_provider(self) -> None:
        if self.api_type in ("openai", "compatible"):
            url = self.base_url or "http://localhost:8000/v1"
            key = self.api_key or "no-key-required"
            self._provider = OpenAIProvider(
                model=self.model or "gpt-4o",
                api_key=key,
                base_url=url,
            )
        elif self.api_type == "anthropic":
            self._provider = AnthropicProvider(
                model=self.model or "claude-sonnet-4-20250514",
                api_key=self.api_key,
            )

    def is_available(self) -> bool:
        return self._provider is not None and self._provider.is_available()

    def generate_fix(self, finding: Finding, code_lines: list[str], context_lines: int = 5) -> str | None:
        if not self._provider:
            logger.warning("Custom provider not initialized")
            return None
        return self._provider.generate_fix(finding, code_lines, context_lines)

    def generate_full_file_fix(
        self,
        file_content: str,
        findings: list[Finding],
        file_path: Path,
        retry_msg: str = "",
    ) -> Optional[str]:
        if not self._provider:
            logger.warning("Custom provider not initialized")
            return None
        if hasattr(self._provider, "generate_full_file_fix"):
            return self._provider.generate_full_file_fix(file_content, findings, file_path, retry_msg=retry_msg)
        return None
