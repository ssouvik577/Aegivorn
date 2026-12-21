"""Adding, changing and removing provider connections."""

from __future__ import annotations

from typing import Any

from django import forms
from django.contrib import messages
from django.db import transaction
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.views.generic import CreateView, FormView, UpdateView

from apps.audit.services import record_event
from apps.core.htmx import ModalFormMixin
from apps.organizations.permissions import Permission
from apps.projects.views import ProjectAccessMixin
from apps.providers.forms import ProviderForm
from apps.providers.models import ProviderConfiguration


class ProviderMixin(ProjectAccessMixin, ModalFormMixin):
    required_permission = Permission.PROVIDER_MANAGE

    def get_cancel_url(self) -> str:
        return self.project.get_absolute_url()

    def find(self) -> ProviderConfiguration:
        return get_object_or_404(
            ProviderConfiguration.objects.filter(project=self.project),
            pk=self.kwargs["provider_id"],  # type: ignore[attr-defined]
        )

    def record(self, event: str, provider: ProviderConfiguration, **details: Any) -> None:
        record_event(
            event,
            actor_id=self.request.user.pk,
            organization_id=self.organization.pk,
            project_id=self.project.pk,
            provider_id=provider.pk,
            kind=provider.kind,
            **details,
        )


class ProviderCreateView(ProviderMixin, CreateView[ProviderConfiguration, ProviderForm]):
    model = ProviderConfiguration
    form_class = ProviderForm
    title = "Connect a provider"
    submit_label = "Connect"

    def get_form_kwargs(self) -> dict[str, Any]:
        return super().get_form_kwargs() | {"project": self.project}

    def form_valid(self, form: ProviderForm) -> HttpResponse:
        with transaction.atomic():
            provider = form.save()
            self.record("provider_created", provider, base_url=provider.base_url)
        messages.success(self.request, "Provider connected.")
        return redirect(self.project)


class ProviderEditView(ProviderMixin, UpdateView[ProviderConfiguration, ProviderForm]):
    model = ProviderConfiguration
    form_class = ProviderForm
    title = "Edit provider"

    def get_object(self, queryset: Any = None) -> ProviderConfiguration:
        return self.find()

    def get_form_kwargs(self) -> dict[str, Any]:
        return super().get_form_kwargs() | {"project": self.project}

    def form_valid(self, form: ProviderForm) -> HttpResponse:
        with transaction.atomic():
            provider = form.save()
            self.record(
                "provider_updated",
                provider,
                base_url=provider.base_url,
                is_active=provider.is_active,
                credential_changed=bool(
                    form.cleaned_data["credential"] or form.cleaned_data.get("remove_credential")
                ),
            )
        messages.success(self.request, "Provider updated.")
        return redirect(self.project)


class ProviderDeleteView(ProviderMixin, FormView[forms.Form]):
    form_class = forms.Form
    title = "Remove provider"
    submit_label = "Remove provider"
    destructive = True

    def get_description(self) -> str:
        return (
            f"{self.find().name} and its stored key are deleted. Requests for its models will fail."
        )

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        self.find()
        return super().post(request, *args, **kwargs)

    def form_valid(self, form: forms.Form) -> HttpResponse:
        provider = self.find()
        with transaction.atomic():
            self.record("provider_deleted", provider)
            provider.delete()
        messages.success(self.request, "Provider removed.")
        return redirect(self.project)
