"""Custom rules and protected texts in the form the engine uses."""

from __future__ import annotations

from datetime import datetime
from functools import lru_cache
from uuid import UUID

from django.conf import settings
from django.db import transaction
from django.utils.crypto import salted_hmac

from aegivorn_engine.policies.schema import PolicyError
from aegivorn_engine.protected import ProtectedText, fingerprints
from aegivorn_engine.rules.loader import CustomRule
from aegivorn_engine.sanitizers.normalizer import TextNormalizer
from apps.organizations.models import Organization
from apps.rules.models import CustomSecurityRule, ProtectedContent

MAX_RULES = 100
MAX_PROTECTED = 50


class RuleLimitError(Exception):
    """The organization has as many entries as it may have."""


@lru_cache(maxsize=2048)
def _compiled(rule_id: UUID, _updated_at: datetime) -> CustomRule:
    """Compiling takes time, so keep the result until the rule changes."""
    rule = CustomSecurityRule.objects.get(pk=rule_id)
    try:
        return rule.to_engine()
    except ValueError:
        raise PolicyError(f"the custom rule {rule.identifier} is not usable") from None


def rules_for(organization_id: UUID) -> tuple[CustomRule, ...]:
    """Raises ``PolicyError`` if a rule cannot be used, rather than leaving it out."""
    active = (
        CustomSecurityRule.objects.filter(
            organization_id=organization_id, enabled=True, deleted_at=None
        )
        .order_by("number")
        .values_list("pk", "updated_at")
    )
    return tuple(_compiled(pk, updated_at) for pk, updated_at in active)


@transaction.atomic
def add(rule: CustomSecurityRule, organization: Organization) -> None:
    Organization.objects.select_for_update().get(pk=organization.pk)  # one number each
    existing = CustomSecurityRule.objects.filter(organization=organization)
    if existing.filter(deleted_at=None).count() >= MAX_RULES:
        raise RuleLimitError
    last = existing.order_by("-number").first()
    rule.organization = organization
    rule.number = last.number + 1 if last else 1
    rule.save()


def fingerprint_key() -> bytes:
    """From the pepper, which unlike the secret key is not meant to be changed."""
    return salted_hmac(
        "aegivorn.fingerprint", "", secret=settings.API_KEY_PEPPER, algorithm="sha256"
    ).digest()


@lru_cache(maxsize=512)
def _protected(content_id: UUID) -> ProtectedText:
    """Safe to cache for the life of the process: an entry never changes."""
    return ProtectedContent.objects.get(pk=content_id).to_engine()


def protected_for(organization_id: UUID) -> tuple[ProtectedText, ...]:
    entries = ProtectedContent.objects.filter(organization_id=organization_id)
    return tuple(_protected(pk) for pk in entries.values_list("pk", flat=True))


def hashes_of(text: str) -> bytes:
    """What is stored of a text. Empty if it is too short to be recognized."""
    normalized = TextNormalizer().normalize_text(text).text
    return b"".join(sorted(fingerprints(normalized, fingerprint_key())))


@transaction.atomic
def protect(content: ProtectedContent, organization: Organization) -> None:
    Organization.objects.select_for_update().get(pk=organization.pk)
    if ProtectedContent.objects.filter(organization=organization).count() >= MAX_PROTECTED:
        raise RuleLimitError
    content.organization = organization
    content.save()
