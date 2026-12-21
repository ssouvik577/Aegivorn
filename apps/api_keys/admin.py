from django.contrib import admin
from django.http import HttpRequest

from apps.api_keys.models import APIKey


@admin.register(APIKey)
class APIKeyAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    """Read-only: keys must be issued and revoked through the services."""

    list_display = ("prefix", "name", "project", "expires_at", "revoked_at", "last_used_at")
    list_select_related = ("project",)
    search_fields = ("prefix", "name", "project__name")
    exclude = ("digest",)

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj: APIKey | None = None) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj: APIKey | None = None) -> bool:
        return False
