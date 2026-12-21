"""Login and password reset with attempt limits."""

from __future__ import annotations

import math
from typing import Any

from django.contrib.auth import views as auth_views
from django.contrib.auth.forms import AuthenticationForm
from django.core.exceptions import PermissionDenied
from django.forms import Form
from django.http import HttpRequest, HttpResponse, HttpResponseBase
from django.shortcuts import redirect
from django.urls import reverse_lazy

from apps.accounts import throttling
from apps.accounts.forms import PasswordResetForm
from apps.accounts.models import User
from apps.core.ratelimit import RateLimiterUnavailableError

UNAVAILABLE = "This is temporarily unavailable. Please try again in a few minutes."


def _wait_message(seconds: int) -> str:
    minutes = math.ceil(seconds / 60)
    return f"Too many attempts. Try again in {minutes} minute{'' if minutes == 1 else 's'}."


class ThrottledFormMixin:
    """Shows the form again with an error when attempts are exhausted."""

    request: HttpRequest

    def refuse(self, message: str, *, status: int, retry_after: int | None = None) -> HttpResponse:
        context = self.get_context_data(form=self.get_form_class()(), refusal=message)  # type: ignore[attr-defined]
        response: HttpResponse = self.render_to_response(context, status=status)  # type: ignore[attr-defined]
        if retry_after is not None:
            response["Retry-After"] = str(retry_after)
        return response


class LoginView(ThrottledFormMixin, auth_views.LoginView):
    template_name = "accounts/login.html"
    redirect_authenticated_user = True

    def get_form_class(self) -> type[AuthenticationForm]:
        return AuthenticationForm

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        email = User.objects.normalize_email(request.POST.get("username"))
        try:
            wait = throttling.login_retry_after(request, email)
            if wait is not None:
                return self.refuse(_wait_message(wait), status=429, retry_after=wait)
            response = super().post(request, *args, **kwargs)
            if request.user.is_authenticated:
                throttling.login_succeeded(request, email)
        except RateLimiterUnavailableError:
            return self.refuse(UNAVAILABLE, status=503)
        return response


class PasswordResetView(ThrottledFormMixin, auth_views.PasswordResetView):
    form_class = PasswordResetForm
    template_name = "accounts/password_reset.html"
    email_template_name = "accounts/email/password_reset.txt"
    subject_template_name = "accounts/email/password_reset_subject.txt"
    success_url = reverse_lazy("accounts:password_reset_done")

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        try:
            wait = throttling.reset_retry_after_for_ip(request)
        except RateLimiterUnavailableError:
            return self.refuse(UNAVAILABLE, status=503)
        if wait is not None:
            return self.refuse(_wait_message(wait), status=429, retry_after=wait)
        return super().post(request, *args, **kwargs)

    def form_valid(self, form: Form) -> HttpResponse:
        email = User.objects.normalize_email(form.cleaned_data["email"])
        try:
            allowed = throttling.reset_allowed_for_account(email)
        except RateLimiterUnavailableError:
            return self.refuse(UNAVAILABLE, status=503)
        if not allowed:
            # Same page as success: a distinct answer would show the limit, and
            # with it that someone has been requesting resets for this address.
            return redirect(self.get_success_url())
        return super().form_valid(form)


def admin_login(
    request: HttpRequest, extra_context: dict[str, Any] | None = None
) -> HttpResponseBase:
    """Replaces the admin's own login form, which has no attempt limit."""
    if request.user.is_authenticated:
        raise PermissionDenied
    return auth_views.redirect_to_login(request.GET.get("next", "/admin/"))
