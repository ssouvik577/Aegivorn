from __future__ import annotations

from collections.abc import Collection
from datetime import datetime, timedelta
from typing import Any

from django import forms
from django.utils import timezone

from apps.api_keys.models import Scope
from apps.api_keys.services import grantable_scopes
from apps.organizations.permissions import Permission


class APIKeyCreateForm(forms.Form):
    EXPIRY_CHOICES = (("30", "30 days"), ("90", "90 days"), ("365", "1 year"), ("never", "Never"))

    name = forms.CharField(
        max_length=100, help_text="Where the key is used, for example the application name."
    )
    scopes = forms.MultipleChoiceField(
        choices=Scope.choices, widget=forms.CheckboxSelectMultiple, initial=[Scope.SCAN]
    )
    expires_in = forms.ChoiceField(choices=EXPIRY_CHOICES, initial="90", label="Expires after")
    rate_limit_per_minute = forms.IntegerField(
        required=False,
        min_value=1,
        max_value=100_000,
        label="Requests per minute",
        help_text="Leave empty for the platform default.",
    )

    def __init__(self, *args: Any, permissions: Collection[Permission], **kwargs: Any) -> None:
        """Offer only scopes that the person may hand out."""
        super().__init__(*args, **kwargs)
        self.fields["scopes"].choices = [  # type: ignore[attr-defined]
            (scope.value, scope.label) for scope in grantable_scopes(permissions)
        ]

    def expiry(self) -> datetime | None:
        days = self.cleaned_data["expires_in"]
        return None if days == "never" else timezone.now() + timedelta(days=int(days))


class APIKeyRotateForm(forms.Form):
    GRACE_CHOICES = (
        ("0", "Immediately"),
        ("1", "After 1 hour"),
        ("24", "After 24 hours"),
        ("168", "After 7 days"),
    )

    grace = forms.ChoiceField(choices=GRACE_CHOICES, initial="24", label="Old key stops working")

    def grace_period(self) -> timedelta:
        return timedelta(hours=int(self.cleaned_data["grace"]))
