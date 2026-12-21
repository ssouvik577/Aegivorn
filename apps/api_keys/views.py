"""Issuing, rotating and revoking keys, and the API identity endpoint."""

from __future__ import annotations

from typing import Any, cast

from django import forms
from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from django.views.generic import FormView
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.models import User
from apps.api_keys import services
from apps.api_keys.forms import APIKeyCreateForm, APIKeyRotateForm
from apps.api_keys.models import APIKey, Scope
from apps.core.api import ErrorSerializer
from apps.core.htmx import ModalFormMixin
from apps.core.log_format import request_id_var
from apps.organizations.permissions import Permission
from apps.projects.views import ProjectAccessMixin


@method_decorator(never_cache, name="dispatch")
class KeyFormView(ProjectAccessMixin, ModalFormMixin, FormView[forms.Form]):
    required_permission = Permission.API_KEY_MANAGE

    def get_cancel_url(self) -> str:
        return self.project.get_absolute_url()

    @property
    def actor(self) -> User:
        return cast(User, self.request.user)

    def show_issued(self, issued: services.IssuedKey) -> HttpResponse:
        """Render the plaintext straight into this response.

        Redirecting would mean keeping it somewhere in between, such as the
        session. never_cache keeps browsers and proxies from storing it.
        """
        template = (
            "issued_modal.html" if getattr(self.request, "htmx", None) else "issued_page.html"
        )
        return render(
            self.request,
            f"api_keys/{template}",
            self.get_context_data(issued=issued, title="Copy your API key"),
        )


class KeyCreateView(KeyFormView):
    form_class = APIKeyCreateForm
    title = "New API key"
    submit_label = "Create key"

    def get_form_kwargs(self) -> dict[str, Any]:
        return super().get_form_kwargs() | {"permissions": self.permissions}

    def form_valid(self, form: forms.Form) -> HttpResponse:
        form = cast(APIKeyCreateForm, form)
        issued = services.issue_key(
            project=self.project,
            name=form.cleaned_data["name"],
            scopes=[Scope(scope) for scope in form.cleaned_data["scopes"]],
            actor=self.actor,
            expires_at=form.expiry(),
            rate_limit_per_minute=form.cleaned_data["rate_limit_per_minute"],
        )
        return self.show_issued(issued)


class KeyActionView(KeyFormView):
    """Base for changes to one existing key."""

    api_key: APIKey

    def load(self) -> None:
        self.api_key = get_object_or_404(
            APIKey.objects.filter(project=self.project), pk=self.kwargs["key_id"]
        )

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        self.load()
        return super().get(request, *args, **kwargs)

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        self.load()
        return super().post(request, *args, **kwargs)


class KeyRotateView(KeyActionView):
    form_class = APIKeyRotateForm
    title = "Rotate API key"
    submit_label = "Rotate key"

    def get_description(self) -> str:
        return (
            f"A new key replaces {self.api_key.prefix}… with the same name, scopes, "
            "rate limit and lifetime."
        )

    def form_valid(self, form: forms.Form) -> HttpResponse:
        form = cast(APIKeyRotateForm, form)
        if not set(self.api_key.scopes) <= set(services.grantable_scopes(self.permissions)):
            form.add_error(None, "Your role does not allow issuing a key with these scopes.")
            return self.form_invalid(form)
        try:
            issued = services.rotate_key(
                api_key=self.api_key, actor=self.actor, grace=form.grace_period()
            )
        except services.APIKeyError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        return self.show_issued(issued)


class KeyRevokeView(KeyActionView):
    form_class = forms.Form
    title = "Revoke API key"
    submit_label = "Revoke key"
    destructive = True

    def get_description(self) -> str:
        return (
            f"{self.api_key.prefix}… ({self.api_key.name}) stops working immediately. "
            "This cannot be undone."
        )

    def form_valid(self, form: forms.Form) -> HttpResponse:
        services.revoke_key(api_key=self.api_key, actor=self.actor)
        messages.success(self.request, "API key revoked.")
        return redirect(self.project)


class IdentitySerializer(serializers.Serializer[dict[str, Any]]):
    request_id = serializers.CharField()
    organization_id = serializers.UUIDField()
    project_id = serializers.UUIDField()
    project_name = serializers.CharField()
    key_prefix = serializers.CharField()
    scopes = serializers.ListField(child=serializers.ChoiceField(choices=Scope.choices))
    rate_limit_per_minute = serializers.IntegerField()
    expires_at = serializers.DateTimeField(allow_null=True)


class WhoAmIView(APIView):
    """Describes the calling key, so integrations can check their configuration."""

    required_scopes: tuple[Scope, ...] = ()

    @extend_schema(
        summary="Identify the calling API key",
        tags=["Identity"],
        responses={
            200: IdentitySerializer,
            401: ErrorSerializer,
            429: ErrorSerializer,
            503: ErrorSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        api_key = cast(APIKey, request.auth)
        return Response(
            IdentitySerializer(
                {
                    "request_id": request_id_var.get(),
                    "organization_id": api_key.project.organization_id,
                    "project_id": api_key.project_id,
                    "project_name": api_key.project.name,
                    "key_prefix": api_key.prefix,
                    "scopes": api_key.scopes,
                    "rate_limit_per_minute": api_key.effective_rate_limit,
                    "expires_at": api_key.expires_at,
                }
            ).data
        )
