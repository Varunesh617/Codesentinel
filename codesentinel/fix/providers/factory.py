from __future__ import annotations

from codesentinel.fix.providers.base import FixProvider
from codesentinel.fix.providers.ollama import OllamaProvider
from codesentinel.fix.providers.openai import OpenAIProvider
from codesentinel.fix.providers.anthropic import AnthropicProvider
from codesentinel.fix.providers.custom import CustomProvider
from codesentinel.models.config import FixConfig
from codesentinel.utils.logger import logger


class ProviderFactory:
    @staticmethod
    def create(config: FixConfig) -> FixProvider | None:
        if not config.enabled:
            return None

        provider = config.provider.lower()
        model = config.model or ""
        api_key = config.api_key or ""
        host = config.host or "http://localhost:11434"
        base_url = config.base_url or ""
        api_type = config.api_type or "compatible"

        resolved_model = "codellama:7b" if provider == "ollama" else "gpt-4o" if provider == "openai" else "claude-sonnet-4-20250514" if provider == "anthropic" else "default"
        effective_model = model or resolved_model
        logger.info(
            "Initializing fix provider: %s (model=%s)",
            provider, effective_model,
        )

        if provider == "ollama":
            return OllamaProvider(model=effective_model, host=host)
        elif provider == "openai":
            return OpenAIProvider(model=effective_model, api_key=api_key, base_url=base_url or "https://api.openai.com/v1")
        elif provider == "anthropic":
            return AnthropicProvider(model=effective_model, api_key=api_key)
        elif provider == "custom":
            return CustomProvider(model=model, api_key=api_key, base_url=base_url, api_type=api_type)
        else:
            logger.warning("Unknown provider: %s", provider)
            return None
