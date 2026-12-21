"""Issuing, rotating, revoking and verifying API keys."""

from __future__ import annotations

import hmac
import re
import secrets
import string
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.accounts.models import User
from apps.api_keys.models import PRIVILEGED_SCOPES, APIKey, APIKeyStatus, Scope
from apps.audit.services import log_event, record_event
from apps.organizations.permissions import Permission
from apps.projects.models import Project

KEY_MARKER = "aeg_live_"
_PUBLIC_ID_LENGTH = 8
_SECRET_BYTES = 32
_ALPHANUMERIC = string.ascii_letters + string.digits
_KEY_PATTERN = re.compile(rf"{KEY_MARKER}[A-Za-z0-9]{{{_PUBLIC_ID_LENGTH}}}[A-Za-z0-9_-]{{43}}")
_PREFIX_LENGTH = len(KEY_MARKER) + _PUBLIC_ID_LENGTH
_LAST_USED_RESOLUTION = timedelta(minutes=1)


class APIKeyError(Exception):
    """A key operation that is not possible. The message is for users."""


@dataclass(frozen=True, slots=True)
class IssuedKey:
    """A new key with its plaintext, which exists only in this object."""

    api_key: APIKey
    plaintext: str = field(repr=False)


def _digest(plaintext: str) -> str:
    """Keyed hash of a key.

    A slow password hash would add nothing: the secret part is 256 random bits,
    far beyond guessing, and this runs on every API request. The pepper makes a
    leaked database useless for recognising keys found elsewhere.
    """
    return hmac.digest(settings.API_KEY_PEPPER.encode(), plaintext.encode(), "sha256").hex()


def _generate() -> tuple[str, str]:
    """Return (prefix, plaintext).

    The public identifier is extra randomness in front of the secret, so showing
    the prefix reveals nothing about the 256-bit secret that follows it.
    """
    public_id = "".join(secrets.choice(_ALPHANUMERIC) for _ in range(_PUBLIC_ID_LENGTH))
    prefix = KEY_MARKER + public_id
    return prefix, prefix + secrets.token_urlsafe(_SECRET_BYTES)


def grantable_scopes(permissions: Collection[Permission]) -> list[Scope]:
    """Scopes a person with these permissions may put on a key.

    Without this, someone who may create keys could obtain, through a key, rights
    over the organization that their role does not have.
    """
    return [
        scope
        for scope in Scope
        if scope not in PRIVILEGED_SCOPES or PRIVILEGED_SCOPES[scope] in permissions
    ]


@transaction.atomic
def issue_key(  # noqa: PLR0913 - keyword-only attributes of the new key
    *,
    project: Project,
    name: str,
    scopes: Sequence[Scope],
    actor: User,
    expires_at: datetime | None = None,
    rate_limit_per_minute: int | None = None,
    rotated_from: APIKey | None = None,
) -> IssuedKey:
    prefix, plaintext = _generate()
    api_key = APIKey.objects.create(
        project=project,
        name=name,
        prefix=prefix,
        digest=_digest(plaintext),
        scopes=[scope.value for scope in scopes],
        rate_limit_per_minute=rate_limit_per_minute,
        expires_at=expires_at,
        created_by=actor,
        rotated_from=rotated_from,
    )
    record_event(
        "api_key_issued",
        actor_id=actor.pk,
        organization_id=project.organization_id,
        project_id=project.pk,
        api_key_id=api_key.pk,
        rotated_from_id=rotated_from.pk if rotated_from else None,
    )
    return IssuedKey(api_key=api_key, plaintext=plaintext)


@transaction.atomic
def rotate_key(*, api_key: APIKey, actor: User, grace: timedelta) -> IssuedKey:
    """Replace a key, keeping the old one valid for ``grace``.

    The successor keeps name, scopes, limit and lifetime.
    """
    current = (
        APIKey.objects.select_for_update(of=("self",)).select_related("project").get(pk=api_key.pk)
    )
    now = timezone.now()
    if current.status_at(now) is not APIKeyStatus.ACTIVE:
        raise APIKeyError("Only an active key can be rotated.")
    lifetime = current.expires_at - current.created_at if current.expires_at else None
    issued = issue_key(
        project=current.project,
        name=current.name,
        scopes=[Scope(scope) for scope in current.scopes],
        actor=actor,
        expires_at=now + lifetime if lifetime else None,
        rate_limit_per_minute=current.rate_limit_per_minute,
        rotated_from=current,
    )
    if grace <= timedelta(0):
        revoke_key(api_key=current, actor=actor)
    else:
        end = now + grace
        current.expires_at = min(current.expires_at, end) if current.expires_at else end
        current.save(update_fields=["expires_at", "updated_at"])
    return issued


@transaction.atomic
def revoke_key(*, api_key: APIKey, actor: User) -> None:
    """Disable a key for good. Revoking twice keeps the first timestamp."""
    updated = APIKey.objects.filter(pk=api_key.pk, revoked_at=None).update(
        revoked_at=timezone.now(), updated_at=timezone.now()
    )
    if updated:
        record_event(
            "api_key_revoked",
            actor_id=actor.pk,
            organization_id=api_key.project.organization_id,
            project_id=api_key.project_id,
            api_key_id=api_key.pk,
        )


def verify_key(plaintext: str) -> APIKey | None:
    """Return the usable key matching ``plaintext``, with project and tenant."""
    if not _KEY_PATTERN.fullmatch(plaintext):
        return None
    api_key = (
        APIKey.objects.select_related("project__organization", "project__policy")
        .filter(prefix=plaintext[:_PREFIX_LENGTH])
        .first()
    )
    if api_key is None or not hmac.compare_digest(api_key.digest, _digest(plaintext)):
        return None
    now = timezone.now()
    if (
        api_key.status_at(now) is not APIKeyStatus.ACTIVE
        or not api_key.project.is_active
        or not api_key.project.organization.is_active
    ):
        log_event("api_key_refused", api_key_id=api_key.pk, status=api_key.status_at(now).value)
        return None
    _touch(api_key, now)
    return api_key


def _touch(api_key: APIKey, now: datetime) -> None:
    """Record use at one-minute resolution, sparing a write on every request."""
    threshold = now - _LAST_USED_RESOLUTION
    if api_key.last_used_at is not None and api_key.last_used_at > threshold:
        return
    APIKey.objects.filter(Q(last_used_at=None) | Q(last_used_at__lte=threshold)).filter(
        pk=api_key.pk
    ).update(last_used_at=now)
