"""Tenant-scoped access control for dashboard views."""

from __future__ import annotations

from typing import Any, ClassVar

from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.http import HttpRequest, HttpResponseBase
from django.shortcuts import get_object_or_404

from apps.organizations.models import Organization
from apps.organizations.permissions import Permission, permissions_for


class OrganizationAccessMixin(LoginRequiredMixin):
    """Resolves the organization in the URL and enforces one permission.

    Outsiders get 404, so they cannot learn which organizations exist. Members
    without the permission get 403. A view that names no permission cannot be
    served at all.
    """

    required_permission: ClassVar[Permission | None] = None
    organization: Organization
    permissions: frozenset[Permission]

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        if self.required_permission is None:
            raise ImproperlyConfigured(f"{type(self).__name__} must set required_permission")
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        user = request.user
        self.organization = get_object_or_404(
            Organization.objects.for_user(user), slug=kwargs["org_slug"]
        )
        self.permissions = permissions_for(user, self.organization)
        if self.required_permission not in self.permissions:
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context: dict[str, Any] = super().get_context_data(**kwargs)  # type: ignore[misc]
        context["organization"] = self.organization
        # For hiding controls only. Enforcement happens in dispatch().
        context["can"] = {permission.name.lower(): True for permission in self.permissions}
        return context
