"""Shared PydanticAI chat model factory."""

from __future__ import annotations

from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider

from highfleet_warden.config import Settings


def build_chat_model(settings: Settings) -> OpenAIChatModel:
    """Build the shared warden chat model that targets the LiteLLM gateway."""
    provider = OpenAIProvider(
        base_url=settings.litellm_url,
        api_key=settings.litellm_api_key or "not-set",
    )
    return OpenAIChatModel(settings.warden_model, provider=provider)
