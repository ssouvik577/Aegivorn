"""Versioned security policies."""

from __future__ import annotations

from typing import Any, ClassVar

from django.conf import settings
from django.db import models
from django.urls import reverse

from aegivorn_engine.policies.schema import PolicyDocument, policy_from_data
from apps.core.models import BaseModel
from apps.organizations.models import Organization


class SecurityPolicyQuerySet(models.QuerySet["SecurityPolicy"]):
    def for_organization(self, organization: Organization) -> SecurityPolicyQuerySet:
        return self.filter(organization=organization)


class SecurityPolicy(BaseModel):
    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="policies"
    )
    name = models.SlugField(max_length=60)
    active_version = models.ForeignKey(
        "PolicyVersion", on_delete=models.PROTECT, null=True, related_name="+"
    )

    objects: ClassVar[models.Manager[SecurityPolicy]] = SecurityPolicyQuerySet.as_manager()

    class Meta:
        verbose_name_plural = "security policies"
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "name"], name="policies_policy_name_unique"
            )
        ]

    def __str__(self) -> str:
        return self.name

    def get_absolute_url(self) -> str:
        return reverse("policies:detail", args=[self.organization.slug, self.name])


class PolicyVersion(BaseModel):
    """Never changes: scan records refer to a policy by name and number."""

    policy = models.ForeignKey(SecurityPolicy, on_delete=models.PROTECT, related_name="versions")
    number = models.PositiveIntegerField()
    content = models.JSONField()
    note = models.CharField(max_length=200, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+"
    )

    class Meta:
        ordering = ["-number"]
        constraints = [
            models.UniqueConstraint(
                fields=["policy", "number"], name="policies_version_number_unique"
            )
        ]

    def __str__(self) -> str:
        return f"{self.policy.name} v{self.number}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self._state.adding:
            raise TypeError("A policy version cannot be changed.")
        super().save(*args, **kwargs)

    @property
    def document(self) -> PolicyDocument:
        """Raises ``PolicyError`` if the stored content is no longer valid."""
        return policy_from_data(self.content)
