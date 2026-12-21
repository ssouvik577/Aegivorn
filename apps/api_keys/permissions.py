from __future__ import annotations

from typing import TYPE_CHECKING

from django.core.exceptions import ImproperlyConfigured
from rest_framework.permissions import BasePermission
from rest_framework.request import Request

from apps.api_keys.models import APIKey

if TYPE_CHECKING:
    # rest_framework.views imports this module while it is being initialized.
    from rest_framework.views import APIView


class HasRequiredScopes(BasePermission):
    """Requires an API key holding every scope in the view's ``required_scopes``.

    A view must declare the attribute, even if empty, so that forgetting it fails
    loudly instead of exposing the endpoint to every key.
    """

    message = "This API key lacks a scope required by this endpoint."

    def has_permission(self, request: Request, view: APIView) -> bool:
        required = getattr(view, "required_scopes", None)
        if required is None:
            raise ImproperlyConfigured(f"{type(view).__name__} must declare required_scopes")
        return isinstance(request.auth, APIKey) and set(required) <= set(request.auth.scopes)
