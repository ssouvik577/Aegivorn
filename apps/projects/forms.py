from typing import Any

from django import forms
from django.utils.text import slugify

from apps.organizations.models import Organization
from apps.policies.models import SecurityPolicy
from apps.projects.models import Project

# Slugs that would collide with fixed URLs below /projects/.
RESERVED_SLUGS = frozenset({"new"})


class ProjectCreateForm(forms.ModelForm[Project]):
    class Meta:
        model = Project
        fields = ["name", "slug", "description"]
        help_texts = {"slug": "Used in URLs. Leave empty to derive it from the name."}

    def __init__(self, *args: Any, organization: Organization, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.instance.organization = organization
        self.fields["slug"].required = False

    def clean(self) -> dict[str, Any]:
        data = super().clean() or {}
        if "slug" in self.errors:
            return data
        slug = data.get("slug") or slugify(data.get("name", ""))[:60]
        data["slug"] = slug
        if not slug:
            self.add_error("slug", "Enter a slug; none can be derived from this name.")
        elif slug in RESERVED_SLUGS:
            self.add_error("slug", "This slug is reserved.")
        elif (
            Project.objects.for_organization(self.instance.organization).filter(slug=slug).exists()
        ):
            self.add_error("slug", "Another project in this organization uses this slug.")
        return data


class ProjectUpdateForm(forms.ModelForm[Project]):
    class Meta:
        model = Project
        fields = ["name", "description", "is_active"]


class ProjectSecurityForm(forms.ModelForm[Project]):
    """Settings that weaken or strengthen protection, kept apart from the others."""

    class Meta:
        model = Project
        fields = ["policy", "sensitivity", "trust_system_messages"]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        field = self.fields["policy"]
        assert isinstance(field, forms.ModelChoiceField)  # noqa: S101  # nosec B101
        field.queryset = SecurityPolicy.objects.for_organization(self.instance.organization)
        field.empty_label = "Built-in default"


class ProjectDeleteForm(forms.Form):
    """Typing the slug takes a moment longer than a click made by mistake."""

    confirmation = forms.CharField(
        max_length=60,
        widget=forms.TextInput(attrs={"autocomplete": "off", "spellcheck": "false"}),
    )

    def __init__(self, *args: Any, project: Project, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.project = project
        self.fields["confirmation"].label = f"Type {project.slug} to confirm"

    def clean_confirmation(self) -> str:
        value: str = self.cleaned_data["confirmation"]
        if value != self.project.slug:
            raise forms.ValidationError("That is not the slug of this project.")
        return value
