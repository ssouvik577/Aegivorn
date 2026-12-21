"""Tenants and their members."""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

from django.conf import settings
from django.db import models
from django.urls import reverse

from apps.core.models import BaseModel

if TYPE_CHECKING:
    from django.contrib.auth.models import AnonymousUser

    from apps.accounts.models import User


class OrganizationQuerySet(models.QuerySet["Organization"]):
    def for_user(self, user: User | AnonymousUser) -> OrganizationQuerySet:
        """The organizations ``user`` may enter. Every tenant lookup starts here."""
        if not user.is_authenticated:
            return self.none()
        if user.is_platform_admin:
            return self
        return self.filter(is_active=True, memberships__user=user)


class Organization(BaseModel):
    name = models.CharField(max_length=100)
    slug = models.SlugField(max_length=60, unique=True)
    is_active = models.BooleanField(
        default=True, help_text="Inactive organizations cannot sign in or use their API keys."
    )

    objects: ClassVar[models.Manager[Organization]] = OrganizationQuerySet.as_manager()

    class Meta:
        ordering = ["name", "id"]

    def __str__(self) -> str:
        return self.name

    def get_absolute_url(self) -> str:
        return reverse("dashboard:overview", args=[self.slug])


class Role(models.TextChoices):
    """Roles within one organization. Platform administrators are superusers."""

    ORG_ADMIN = "ORG_ADMIN", "Organization administrator"
    SECURITY_ANALYST = "SECURITY_ANALYST", "Security analyst"
    DEVELOPER = "DEVELOPER", "Developer"
    AUDITOR = "AUDITOR", "Read-only auditor"


class OrganizationMembership(BaseModel):
    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="memberships"
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="memberships"
    )
    role = models.CharField(max_length=20, choices=Role)

    class Meta:
        ordering = ["user__email"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "user"], name="organizations_membership_unique"
            ),
            models.CheckConstraint(
                condition=models.Q(role__in=Role.values), name="organizations_membership_role_valid"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.user_id} {self.role}"
