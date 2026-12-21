"""Azure OpenAI, through its OpenAI-compatible v1 interface.

The base URL ends in ``/openai/v1``, and the model is the name of the deployment.
"""

from __future__ import annotations

from typing import ClassVar

from aegivorn_engine.providers.base import ChatRequest, ProviderKind, UpstreamRequest
from aegivorn_engine.providers.openai import OpenAIAdapter


class AzureOpenAIAdapter(OpenAIAdapter):
    kind: ClassVar[ProviderKind] = ProviderKind.AZURE_OPENAI

    def build(self, request: ChatRequest, credential: str | None) -> UpstreamRequest:
        upstream = super().build(request, None)
        return upstream.model_copy(update={"headers": {"api-key": credential or ""}})
