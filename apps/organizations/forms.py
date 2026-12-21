from typing import Any

from django import forms
from django.utils.text import slugify

from apps.organizations.models import Organization, Role

# Slugs that would collide with fixed URLs below /orgs/.
RESERVED_SLUGS = frozenset({"new"})


class OrganizationForm(forms.ModelForm[Organization]):
    class Meta:
        model = Organization
        fields = ["name", "slug"]
        help_texts = {"slug": "Used in URLs. Leave empty to derive it from the name."}

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["slug"].required = False

    def clean(self) -> dict[str, Any]:
        data = super().clean() or {}
        if "slug" not in self.errors:
            slug = data.get("slug") or slugify(data.get("name", ""))[:60]
            if not slug:
                self.add_error("slug", "Enter a slug; none can be derived from this name.")
            elif slug in RESERVED_SLUGS:
                self.add_error("slug", "This slug is reserved.")
            data["slug"] = slug
        return data


class OrganizationNameForm(forms.ModelForm[Organization]):
    """The slug is fixed after creation because integrations may link to it."""

    class Meta:
        model = Organization
        fields = ["name"]


class MemberAddForm(forms.Form):
    email = forms.EmailField(max_length=254, label="Email address")
    role = forms.ChoiceField(choices=Role.choices, initial=Role.DEVELOPER)


class MemberRoleForm(forms.Form):
    role = forms.ChoiceField(choices=Role.choices)
