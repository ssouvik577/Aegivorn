"""Project list, detail and editing."""

from __future__ import annotations

from typing import Any

from django.contrib import messages
from django.db import transaction
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils import timezone
from django.views.generic import CreateView, FormView, ListView, UpdateView

from apps.api_keys.models import APIKey
from apps.audit.services import record_event
from apps.core.htmx import ModalFormMixin, PartialListMixin
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.permissions import Permission
from apps.projects import services
from apps.projects.forms import (
    ProjectCreateForm,
    ProjectDeleteForm,
    ProjectSecurityForm,
    ProjectUpdateForm,
)
from apps.projects.models import Project


class ProjectAccessMixin(OrganizationAccessMixin):
    """Also resolves the project in the URL, within the organization."""

    @property
    def project(self) -> Project:
        if not hasattr(self, "_project"):
            self._project = get_object_or_404(
                Project.objects.for_organization(self.organization).select_related(
                    "organization", "policy__active_version"
                ),
                slug=self.kwargs["project_slug"],  # type: ignore[attr-defined]
            )
        return self._project

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        return super().get_context_data(**kwargs) | {"project": self.project}


class ProjectListView(OrganizationAccessMixin, PartialListMixin, ListView[Project]):
    template_name = "projects/list.html"
    list_template_name = "projects/partials/project_table.html"
    list_id = "project-list"
    context_object_name = "projects"
    paginate_by = 25
    required_permission = Permission.PROJECT_VIEW

    def get_queryset(self) -> Any:
        projects = Project.objects.for_organization(self.organization).select_related(
            "organization"
        )
        if query := self.request.GET.get("q", "").strip():
            projects = projects.filter(Q(name__icontains=query) | Q(slug__icontains=query))
        status = self.request.GET.get("status")
        if status in ("active", "inactive"):
            projects = projects.filter(is_active=status == "active")
        usable = Q(api_keys__revoked_at=None) & (
            Q(api_keys__expires_at=None) | Q(api_keys__expires_at__gt=timezone.now())
        )
        # Aggregation drops the default ordering, which pagination depends on.
        return projects.annotate(active_key_count=Count("api_keys", filter=usable)).order_by(
            "name", "id"
        )


class ProjectDetailView(ProjectAccessMixin, PartialListMixin, ListView[APIKey]):
    """A project and its API keys."""

    template_name = "projects/detail.html"
    list_template_name = "api_keys/partials/key_table.html"
    list_id = "key-list"
    context_object_name = "api_keys"
    paginate_by = 25
    required_permission = Permission.PROJECT_VIEW

    def get_queryset(self) -> Any:
        if Permission.API_KEY_VIEW not in self.permissions:
            return APIKey.objects.none()
        return APIKey.objects.filter(project=self.project).select_related("created_by")

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        providers = self.project.providers.all()
        return super().get_context_data(**kwargs) | {
            "providers": providers,
            "webhooks": self.project.webhooks.all(),
            "base": self.request.build_absolute_uri("/").rstrip("/"),
        }


class ProjectCreateView(
    OrganizationAccessMixin, ModalFormMixin, CreateView[Project, ProjectCreateForm]
):
    model = Project
    form_class = ProjectCreateForm
    required_permission = Permission.PROJECT_MANAGE
    title = "New project"
    submit_label = "Create project"

    def get_form_kwargs(self) -> dict[str, Any]:
        return super().get_form_kwargs() | {"organization": self.organization}

    def get_cancel_url(self) -> str:
        return reverse("projects:list", args=[self.organization.slug])

    def form_valid(self, form: ProjectCreateForm) -> HttpResponse:
        project = form.save()
        record_event(
            "project_created",
            actor_id=self.request.user.pk,
            organization_id=self.organization.pk,
            project_id=project.pk,
        )
        messages.success(self.request, "Project created.")
        return redirect(project)


class ProjectUpdateView(ProjectAccessMixin, ModalFormMixin, UpdateView[Project, ProjectUpdateForm]):
    model = Project
    form_class = ProjectUpdateForm
    required_permission = Permission.PROJECT_MANAGE
    title = "Edit project"

    def get_object(self, queryset: Any = None) -> Project:
        return self.project

    def get_cancel_url(self) -> str:
        return self.project.get_absolute_url()

    def form_valid(self, form: ProjectUpdateForm) -> HttpResponse:
        project = form.save()
        record_event(
            "project_updated",
            actor_id=self.request.user.pk,
            organization_id=self.organization.pk,
            project_id=project.pk,
            is_active=project.is_active,
        )
        messages.success(self.request, "Project updated.")
        return redirect(project)


class ProjectSecurityView(
    ProjectAccessMixin, ModalFormMixin, UpdateView[Project, ProjectSecurityForm]
):
    """Needs the right to manage policies: choosing a weaker one has the same effect."""

    model = Project
    form_class = ProjectSecurityForm
    required_permission = Permission.POLICY_MANAGE
    title = "Project security"

    def get_object(self, queryset: Any = None) -> Project:
        return self.project

    def get_cancel_url(self) -> str:
        return self.project.get_absolute_url()

    def form_valid(self, form: ProjectSecurityForm) -> HttpResponse:
        with transaction.atomic():
            project = form.save()
            record_event(
                "project_security_updated",
                actor_id=self.request.user.pk,
                organization_id=self.organization.pk,
                project_id=project.pk,
                policy=project.policy.name if project.policy else None,
                sensitivity=project.sensitivity,
                trust_system_messages=project.trust_system_messages,
            )
        messages.success(self.request, "Project security updated.")
        return redirect(project)


class ProjectDeleteView(ProjectAccessMixin, ModalFormMixin, FormView[ProjectDeleteForm]):
    """Administrators only, because it also removes records of what happened."""

    form_class = ProjectDeleteForm
    required_permission = Permission.PROJECT_DELETE
    title = "Delete project"
    submit_label = "Delete for good"
    destructive = True

    def get_description(self) -> str:
        counts = services.contents(self.project).items()
        lost = ", ".join(f"{name} ({count})" for name, count in counts if count)
        belongings = f" together with its {lost}" if lost else ""
        return (
            f"“{self.project.name}” is deleted{belongings}. Applications that use its keys stop "
            "working at once. This cannot be undone. To only pause it, edit the project and "
            "switch it off."
        )

    def get_form_kwargs(self) -> dict[str, Any]:
        return super().get_form_kwargs() | {"project": self.project}

    def get_cancel_url(self) -> str:
        return self.project.get_absolute_url()

    def form_valid(self, form: ProjectDeleteForm) -> HttpResponse:
        name = self.project.name
        try:
            services.delete(self.project, actor_id=self.request.user.pk)
        except services.ProjectBusyError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        messages.success(self.request, f"Project “{name}” was deleted.")
        return redirect("projects:list", self.organization.slug)
