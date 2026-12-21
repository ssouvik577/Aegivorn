"""Bearer authentication for machine clients."""

from __future__ import annotations

from dataclasses import dataclass

from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.request import Request

from apps.api_keys.models import APIKey
from apps.api_keys.services import verify_key


@dataclass(frozen=True, slots=True)
class ProjectPrincipal:
    """``request.user`` for API calls: a project, not a person."""

    api_key: APIKey

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def pk(self) -> str:
        return str(self.api_key.pk)


class APIKeyAuthentication(BaseAuthentication):
    """``Authorization: Bearer aeg_live_...``, as OpenAI-compatible clients send."""

    keyword = "Bearer"

    def authenticate(self, request: Request) -> tuple[ProjectPrincipal, APIKey] | None:
        header = request.headers.get("Authorization", "")
        if not header:
            return None
        scheme, _, credential = header.partition(" ")
        if scheme.lower() != self.keyword.lower():
            return None
        api_key = verify_key(credential.strip())
        if api_key is None:
            # One message for every cause, so responses do not reveal whether a
            # key exists, has expired or was revoked. The log has the cause.
            raise AuthenticationFailed("The API key is not valid.")
        return ProjectPrincipal(api_key), api_key

    def authenticate_header(self, request: Request) -> str:
        return f'{self.keyword} realm="aegivorn"'
