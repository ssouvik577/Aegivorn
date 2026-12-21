from django.contrib import admin
from django.http import HttpRequest

from apps.policies.models import SecurityPolicy


@admin.register(SecurityPolicy)
class SecurityPolicyAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    """Read-only: changes must go through the services, which version and record them."""

    list_display = ("name", "organization", "active_version", "updated_at")
    list_select_related = ("organization", "active_version__policy")
    search_fields = ("name", "organization__name")

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(
        self, request: HttpRequest, obj: SecurityPolicy | None = None
    ) -> bool:
        return False

    def has_delete_permission(
        self, request: HttpRequest, obj: SecurityPolicy | None = None
    ) -> bool:
        return False
