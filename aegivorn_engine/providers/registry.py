"""Adapters by provider kind."""

from aegivorn_engine.providers.anthropic import AnthropicAdapter
from aegivorn_engine.providers.azure import AzureOpenAIAdapter
from aegivorn_engine.providers.base import ProviderAdapter, ProviderKind
from aegivorn_engine.providers.ollama import OllamaAdapter
from aegivorn_engine.providers.openai import OpenAIAdapter, OpenAICompatibleAdapter

_ADAPTERS: dict[ProviderKind, ProviderAdapter] = {
    adapter.kind: adapter
    for adapter in (
        OpenAIAdapter(),
        OpenAICompatibleAdapter(),
        OllamaAdapter(),
        AzureOpenAIAdapter(),
        AnthropicAdapter(),
    )
}


def adapter_for(kind: ProviderKind) -> ProviderAdapter:
    return _ADAPTERS[kind]
