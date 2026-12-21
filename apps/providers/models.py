"""Connections from projects to model providers."""

from __future__ import annotations

from typing import ClassVar

from django.contrib.postgres.fields import ArrayField
from django.db import models

from aegivorn_engine.providers.base import ProviderKind
from apps.core.models import BaseModel
from apps.organizations.models import Organization
from apps.providers import crypto

OPENAI_URL = "https://api.openai.com/v1"


class Kind(models.TextChoices):
    """Mirrors ``ProviderKind``; a test keeps the two equal."""

    OPENAI = "openai", "OpenAI"
    OPENAI_COMPATIBLE = "openai_compatible", "OpenAI-compatible service"
    OLLAMA = "ollama", "Ollama"
    AZURE_OPENAI = "azure_openai", "Azure OpenAI"
    ANTHROPIC = "anthropic", "Anthropic"


ANTHROPIC_URL = "https://api.anthropic.com/v1"
FIXED_URLS = {Kind.OPENAI: OPENAI_URL, Kind.ANTHROPIC: ANTHROPIC_URL}
NEEDS_KEY = frozenset({Kind.OPENAI, Kind.AZURE_OPENAI, Kind.ANTHROPIC})


class ProviderConfigurationQuerySet(models.QuerySet["ProviderConfiguration"]):
    def for_organization(self, organization: Organization) -> ProviderConfigurationQuerySet:
        return self.filter(project__organization=organization)


class ProviderConfiguration(BaseModel):
    project = models.ForeignKey(
        "projects.Project", on_delete=models.PROTECT, related_name="providers"
    )
    name = models.CharField(max_length=100)
    kind = models.CharField(max_length=20, choices=Kind)
    base_url = models.CharField(max_length=300)
    model_names = ArrayField(
        models.CharField(max_length=200), help_text="Model names that are sent to this provider."
    )
    encrypted_credential = models.TextField(blank=True, editable=False)
    credential_hint = models.CharField(max_length=8, blank=True, editable=False)
    is_active = models.BooleanField("active", default=True)

    objects: ClassVar[models.Manager[ProviderConfiguration]] = (
        ProviderConfigurationQuerySet.as_manager()
    )

    class Meta:
        ordering = ["name", "id"]
        constraints = [
            models.UniqueConstraint(fields=["project", "name"], name="providers_name_unique")
        ]

    def __str__(self) -> str:
        return self.name

    @property
    def provider_kind(self) -> ProviderKind:
        return ProviderKind(self.kind)

    def set_credential(self, secret: str) -> None:
        self.encrypted_credential = crypto.encrypt(secret, owner=self.pk)
        # Enough to recognise a long key; nothing of a short one.
        self.credential_hint = secret[-4:] if len(secret) >= 20 else ""

    def get_credential(self) -> str | None:
        if not self.encrypted_credential:
            return None
        return crypto.decrypt(self.encrypted_credential, owner=self.pk)
