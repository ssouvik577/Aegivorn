"""Organization settings and membership management."""

from __future__ import annotations

from typing import Any, cast

from django import forms
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.generic import CreateView, FormView, ListView, UpdateView

from apps.accounts.models import User
from apps.audit.services import record_event
from apps.core.htmx import ModalFormMixin, PartialListMixin
from apps.organizations import services
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.forms import (
    MemberAddForm,
    MemberRoleForm,
    OrganizationForm,
    OrganizationNameForm,
)
from apps.organizations.models import Organization, OrganizationMembership, Role
from apps.organizations.permissions import Permission


class OrganizationCreateView(
    LoginRequiredMixin,
    UserPassesTestMixin,
    ModalFormMixin,
    CreateView[Organization, OrganizationForm],
):
    model = Organization
    form_class = OrganizationForm
    title = "New organization"
    submit_label = "Create organization"

    def test_func(self) -> bool:
        return cast(User, self.request.user).is_platform_admin

    def get_cancel_url(self) -> str:
        return reverse("dashboard:home")

    def form_valid(self, form: OrganizationForm) -> HttpResponse:
        organization = form.save()
        record_event(
            "organization_created", actor_id=self.request.user.pk, organization_id=organization.pk
        )
        messages.success(self.request, "Organization created. Add its first administrator next.")
        return redirect("organizations:members", organization.slug)


class OrganizationSettingsView(
    OrganizationAccessMixin, UpdateView[Organization, OrganizationNameForm]
):
    template_name = "organizations/settings.html"
    form_class = OrganizationNameForm
    required_permission = Permission.ORGANIZATION_MANAGE

    def get_object(self, queryset: Any = None) -> Organization:
        # A copy, so an invalid name is not shown in the rest of the page.
        return Organization.objects.get(pk=self.organization.pk)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        context["organization"] = self.organization
        return context

    def form_valid(self, form: OrganizationNameForm) -> HttpResponse:
        form.save()
        record_event(
            "organization_updated",
            actor_id=self.request.user.pk,
            organization_id=self.organization.pk,
        )
        messages.success(self.request, "Settings saved.")
        return redirect("organizations:settings", self.organization.slug)


class MemberListView(OrganizationAccessMixin, PartialListMixin, ListView[OrganizationMembership]):
    template_name = "organizations/members.html"
    list_template_name = "organizations/partials/member_table.html"
    list_id = "member-list"
    context_object_name = "memberships"
    paginate_by = 25
    required_permission = Permission.MEMBER_VIEW

    def get_queryset(self) -> Any:
        members = OrganizationMembership.objects.filter(
            organization=self.organization
        ).select_related("user")
        if query := self.request.GET.get("q", "").strip():
            members = members.filter(user__email__icontains=query)
        return members


class MemberAddView(OrganizationAccessMixin, ModalFormMixin, FormView[MemberAddForm]):
    form_class = MemberAddForm
    required_permission = Permission.MEMBER_MANAGE
    title = "Add member"
    submit_label = "Add member"
    description = "They receive an email. New people also get a link to set their password."

    def get_cancel_url(self) -> str:
        return reverse("organizations:members", args=[self.organization.slug])

    def form_valid(self, form: MemberAddForm) -> HttpResponse:
        try:
            user = services.add_member(
                organization=self.organization,
                email=form.cleaned_data["email"],
                role=Role(form.cleaned_data["role"]),
                actor=cast(User, self.request.user),
            )
        except services.MembershipError as exc:
            form.add_error("email", str(exc))
            return self.form_invalid(form)
        if services.send_member_added_email(
            self.request, user=user, organization=self.organization
        ):
            messages.success(self.request, f"{user.email} was added.")
        else:
            messages.warning(
                self.request,
                f"{user.email} was added, but the email could not be sent. "
                "They can get a sign-in link from the password reset page.",
            )
        return redirect(self.get_cancel_url())


class MembershipActionView(OrganizationAccessMixin, ModalFormMixin, FormView[forms.Form]):
    """Base for changes to one existing membership."""

    required_permission = Permission.MEMBER_MANAGE
    membership: OrganizationMembership

    def load(self) -> None:
        self.membership = get_object_or_404(
            OrganizationMembership.objects.select_related("user"),
            pk=self.kwargs["membership_id"],
            organization=self.organization,
        )

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        self.load()
        return super().get(request, *args, **kwargs)

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        self.load()
        return super().post(request, *args, **kwargs)

    def get_cancel_url(self) -> str:
        return reverse("organizations:members", args=[self.organization.slug])

    def apply(self, form: forms.Form) -> str:
        """Make the change and return the confirmation message."""
        raise NotImplementedError

    def form_valid(self, form: forms.Form) -> HttpResponse:
        try:
            message = self.apply(form)
        except services.MembershipError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        messages.success(self.request, message)
        return redirect(self.get_cancel_url())


class MemberRoleView(MembershipActionView):
    form_class = MemberRoleForm
    title = "Change role"

    def get_initial(self) -> dict[str, Any]:
        return {"role": self.membership.role}

    def get_description(self) -> str:
        return self.membership.user.email

    def apply(self, form: forms.Form) -> str:
        services.change_role(
            membership=self.membership,
            role=Role(form.cleaned_data["role"]),
            actor=cast(User, self.request.user),
        )
        return f"Role of {self.membership.user.email} updated."


class MemberRemoveView(MembershipActionView):
    form_class = forms.Form
    title = "Remove member"
    submit_label = "Remove member"
    destructive = True

    def get_description(self) -> str:
        return (
            f"{self.membership.user.email} will lose access to {self.organization.name}. "
            "API keys they created keep working."
        )

    def apply(self, form: forms.Form) -> str:
        email = self.membership.user.email
        services.remove_member(membership=self.membership, actor=cast(User, self.request.user))
        return f"{email} was removed."
