"""Policy pages."""

from __future__ import annotations

from typing import Any

from django import forms
from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.generic import FormView, ListView, TemplateView, View

from aegivorn_engine.policies.schema import PolicyDocument, PolicyError
from apps.core.htmx import ModalFormMixin
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.permissions import Permission
from apps.policies import services
from apps.policies.forms import PolicyForm, PolicyImportForm
from apps.policies.models import PolicyVersion, SecurityPolicy


class PolicyAccessMixin(OrganizationAccessMixin):
    """Also resolves the policy in the URL, within the organization."""

    @property
    def policy(self) -> SecurityPolicy:
        if not hasattr(self, "_policy"):
            self._policy = get_object_or_404(
                SecurityPolicy.objects.for_organization(self.organization).select_related(
                    "active_version", "organization"
                ),
                name=self.kwargs["policy_name"],  # type: ignore[attr-defined]
            )
        return self._policy

    def version(self, number: int) -> PolicyVersion:
        return get_object_or_404(self.policy.versions.select_related("policy"), number=number)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        return super().get_context_data(**kwargs) | {"policy": self.policy}


class PolicyListView(OrganizationAccessMixin, ListView[SecurityPolicy]):
    template_name = "policies/list.html"
    context_object_name = "policies"
    paginate_by = 50
    required_permission = Permission.POLICY_VIEW

    def get_queryset(self) -> Any:
        return (
            SecurityPolicy.objects.for_organization(self.organization)
            .select_related("active_version", "organization")
            .prefetch_related("projects")
        )

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        builtin = [evaluator.document for evaluator in services.builtin_policies().values()]
        return super().get_context_data(**kwargs) | {"builtin": builtin}


class PolicyDetailView(PolicyAccessMixin, TemplateView):
    template_name = "policies/detail.html"
    required_permission = Permission.POLICY_VIEW

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        active = self.policy.active_version
        document = None
        try:
            document = active.document if active else None
        except PolicyError as exc:
            messages.error(self.request, f"The active version is not valid: {exc}")
        return super().get_context_data(**kwargs) | {
            "document": document,
            "versions": self.policy.versions.select_related("created_by")[:100],
            "projects": self.policy.projects.select_related("organization"),
        }


class PolicyFormView(OrganizationAccessMixin, FormView[PolicyForm]):
    template_name = "policies/form.html"
    form_class = PolicyForm
    required_permission = Permission.POLICY_MANAGE

    def form_invalid(self, form: PolicyForm) -> HttpResponse:
        return self.render_to_response(self.get_context_data(form=form), status=422)


class PolicyCreateView(PolicyFormView):
    def get_form_kwargs(self) -> dict[str, Any]:
        builtin = services.builtin_policies()
        base = builtin.get(self.request.GET.get("from", ""), builtin[services.DEFAULT_POLICY])
        return super().get_form_kwargs() | {"base": base.document}

    def form_valid(self, form: PolicyForm) -> HttpResponse:
        assert form.document is not None  # noqa: S101  # nosec B101 - set by clean()
        try:
            policy = services.create_policy(
                organization=self.organization,
                document=form.document,
                actor_id=self.request.user.pk,
                note=form.cleaned_data["note"],
            )
        except services.PolicyChangeError as exc:
            form.add_error("name", str(exc))
            return self.form_invalid(form)
        messages.success(self.request, "Policy created. Assign it to a project to use it.")
        return redirect(policy)


class PolicyEditView(PolicyAccessMixin, PolicyFormView):
    """Edits the newest version, which is not necessarily the active one."""

    def _base(self) -> PolicyDocument:
        newest = self.policy.versions.select_related("policy").first()
        try:
            if newest is not None:
                return newest.document
        except PolicyError:
            messages.warning(
                self.request, "The newest version is not valid. The form shows the defaults."
            )
        default = services.builtin_policies()[services.DEFAULT_POLICY].document
        return default.model_copy(update={"name": self.policy.name})

    def get_form_kwargs(self) -> dict[str, Any]:
        return super().get_form_kwargs() | {"base": self._base(), "editing": True}

    def form_valid(self, form: PolicyForm) -> HttpResponse:
        assert form.document is not None  # noqa: S101  # nosec B101 - set by clean()
        actor_id = self.request.user.pk
        version = services.add_version(
            policy=self.policy,
            document=form.document,
            actor_id=actor_id,
            note=form.cleaned_data["note"],
        )
        if form.cleaned_data["activate"]:
            services.activate(policy=self.policy, version=version, actor_id=actor_id)
            messages.success(self.request, f"Version {version.number} is now active.")
        else:
            messages.success(
                self.request, f"Version {version.number} saved. It has no effect until activated."
            )
        return redirect(self.policy)


class PolicyImportView(OrganizationAccessMixin, FormView[PolicyImportForm]):
    """Creates a policy, or a new inactive version if the name exists."""

    template_name = "policies/import.html"
    form_class = PolicyImportForm
    required_permission = Permission.POLICY_MANAGE

    def form_invalid(self, form: PolicyImportForm) -> HttpResponse:
        return self.render_to_response(self.get_context_data(form=form), status=422)

    def form_valid(self, form: PolicyImportForm) -> HttpResponse:
        actor_id, note = self.request.user.pk, form.cleaned_data["note"]
        policy = (
            SecurityPolicy.objects.for_organization(self.organization)
            .filter(name=form.document.name)
            .first()
        )
        if policy is not None:
            version = services.add_version(
                policy=policy, document=form.document, actor_id=actor_id, note=note
            )
            messages.success(
                self.request, f"Imported as version {version.number}. Activate it to use it."
            )
            return redirect(policy)
        try:
            policy = services.create_policy(
                organization=self.organization,
                document=form.document,
                actor_id=actor_id,
                note=note,
            )
        except services.PolicyChangeError as exc:
            form.add_error("yaml", str(exc))
            return self.form_invalid(form)
        messages.success(self.request, "Policy imported. Assign it to a project to use it.")
        return redirect(policy)


class PolicyExportView(PolicyAccessMixin, View):
    required_permission = Permission.POLICY_VIEW

    def get(self, request: HttpRequest, **kwargs: Any) -> HttpResponse:
        version = self.version(kwargs["number"])
        try:
            content = version.document.to_yaml()
        except PolicyError:
            return HttpResponse("This version is no longer valid.", status=409)
        response = HttpResponse(content, content_type="application/yaml")
        filename = f"{self.policy.name}-v{version.number}.yaml"
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response


class PolicyActivateView(PolicyAccessMixin, ModalFormMixin, FormView[forms.Form]):
    form_class = forms.Form
    required_permission = Permission.POLICY_MANAGE
    title = "Activate version"
    submit_label = "Activate"

    def get_cancel_url(self) -> str:
        return self.policy.get_absolute_url()

    def get_description(self) -> str:
        count = self.policy.projects.count()
        projects = "1 project uses" if count == 1 else f"{count} projects use"
        return (
            f"Version {self.kwargs['number']} of {self.policy.name} takes effect immediately. "
            f"{projects} this policy."
        )

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        self.version(kwargs["number"])
        return super().get(request, *args, **kwargs)

    def form_valid(self, form: forms.Form) -> HttpResponse:
        version = self.version(self.kwargs["number"])
        try:
            services.activate(policy=self.policy, version=version, actor_id=self.request.user.pk)
        except services.PolicyChangeError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        messages.success(self.request, f"Version {version.number} is now active.")
        return redirect(self.policy)


class PolicyRollbackView(PolicyAccessMixin, ModalFormMixin, FormView[forms.Form]):
    form_class = forms.Form
    required_permission = Permission.POLICY_MANAGE
    title = "Roll back policy"
    submit_label = "Roll back"
    description = "Activates the version before the active one. No version is deleted."

    def get_cancel_url(self) -> str:
        return reverse("policies:detail", args=[self.organization.slug, self.policy.name])

    def form_valid(self, form: forms.Form) -> HttpResponse:
        try:
            version = services.rollback(policy=self.policy, actor_id=self.request.user.pk)
        except services.PolicyChangeError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        messages.success(self.request, f"Version {version.number} is active again.")
        return redirect(self.policy)
