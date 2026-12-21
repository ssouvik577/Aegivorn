"""Projects: the unit that owns API keys and, later, policies and events."""

from __future__ import annotations

from typing import ClassVar

from django.db import models
from django.urls import reverse

from apps.core.models import BaseModel
from apps.organizations.models import Organization


class Sensitivity(models.TextChoices):
    """Mirrors the engine's enum; a test keeps the two equal."""

    STANDARD = "STANDARD", "Standard"
    ELEVATED = "ELEVATED", "Elevated"
    HIGH = "HIGH", "High"


class ProjectQuerySet(models.QuerySet["Project"]):
    def for_organization(self, organization: Organization) -> ProjectQuerySet:
        return self.filter(organization=organization)


class Project(BaseModel):
    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="projects"
    )
    name = models.CharField(max_length=100)
    slug = models.SlugField(max_length=60)
    description = models.CharField(max_length=300, blank=True)
    sensitivity = models.CharField(
        max_length=10,
        choices=Sensitivity,
        default=Sensitivity.STANDARD,
        help_text="How much harm an incident could do. Raises the risk score of findings.",
    )
    policy = models.ForeignKey(
        "policies.SecurityPolicy",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="projects",
        help_text="Empty uses the built-in default policy.",
    )
    trust_system_messages = models.BooleanField(
        default=False,
        help_text=(
            "Exempts system messages from attack detection. Choose this only if the application "
            "writes them itself and never puts user or retrieved text into them."
        ),
    )
    is_active = models.BooleanField(
        "active", default=True, help_text="API keys of an inactive project are refused."
    )

    objects: ClassVar[models.Manager[Project]] = ProjectQuerySet.as_manager()

    class Meta:
        ordering = ["name", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "slug"], name="projects_project_slug_unique"
            )
        ]

    def __str__(self) -> str:
        return self.name

    def get_absolute_url(self) -> str:
        return reverse("projects:detail", args=[self.organization.slug, self.slug])
