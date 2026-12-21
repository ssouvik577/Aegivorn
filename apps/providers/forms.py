from __future__ import annotations

import re
from typing import Any

from django import forms

from apps.projects.models import Project
from apps.providers.destinations import clean_base_url
from apps.providers.models import FIXED_URLS, NEEDS_KEY, Kind, ProviderConfiguration

_MODEL = re.compile(r"[\w.:/@+-]{1,200}")


class ProviderForm(forms.ModelForm[ProviderConfiguration]):
    model_list = forms.CharField(
        label="Models",
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text="One per line, exactly as the provider names them.",
    )
    credential = forms.CharField(
        required=False,
        max_length=500,
        label="API key of the provider",
        widget=forms.PasswordInput(attrs={"autocomplete": "off"}, render_value=False),
    )
    remove_credential = forms.BooleanField(required=False, label="Remove the stored key")

    class Meta:
        model = ProviderConfiguration
        fields = ["name", "kind", "base_url", "is_active"]
        help_texts = {
            "base_url": (
                "Not used for OpenAI and Anthropic. Otherwise for example "
                "http://host.docker.internal:11434 for Ollama, or "
                "https://NAME.openai.azure.com/openai/v1 for Azure. The operator decides which "
                "addresses are permitted."
            )
        }

    field_order = ["name", "kind", "base_url", "model_list", "credential", "remove_credential"]

    def __init__(self, *args: Any, project: Project, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.project = project
        self.stored_url = self.instance.base_url
        self.fields["base_url"].required = False
        self.fields["model_list"].initial = "\n".join(self.instance.model_names or [])
        if self.instance.encrypted_credential:
            ending = self.instance.credential_hint
            self.fields["credential"].help_text = (
                f"A key{f' ending in {ending}' if ending else ''} is stored. "
                "Leave empty to keep it."
            )
        else:
            del self.fields["remove_credential"]

    def clean_credential(self) -> str:
        value: str = self.cleaned_data["credential"]
        # It becomes an HTTP header, where a line break would start another one.
        if value and not re.fullmatch(r"[\x21-\x7e]+", value):
            raise forms.ValidationError("The key contains characters that are not allowed.")
        return value

    def clean_model_list(self) -> list[str]:
        names = [line.strip() for line in self.cleaned_data["model_list"].splitlines()]
        names = list(dict.fromkeys(filter(None, names)))
        if not names or len(names) > 100:
            raise forms.ValidationError("Enter between 1 and 100 model names.")
        for name in names:
            if not _MODEL.fullmatch(name):
                raise forms.ValidationError(
                    "A model name contains characters that are not allowed."
                )
        return names

    def clean(self) -> dict[str, Any]:
        data = super().clean() or {}
        kind = data.get("kind")
        if kind in FIXED_URLS:
            data["base_url"] = FIXED_URLS[Kind(kind)]
        if "base_url" not in self.errors:
            try:
                data["base_url"] = clean_base_url(data.get("base_url") or "")
            except forms.ValidationError as exc:
                self.add_error("base_url", exc)
        moved = self.instance.encrypted_credential and data.get("base_url") != self.stored_url
        if moved and not data.get("credential") and not data.get("remove_credential"):
            # Otherwise whoever may edit could send a key they cannot see elsewhere.
            self.add_error("credential", "Enter the key again, because the address changed.")
        has_key = data.get("credential") or (
            self.instance.encrypted_credential and not data.get("remove_credential")
        )
        if kind in NEEDS_KEY and not has_key and "credential" not in self.errors:
            self.add_error("credential", f"{Kind(kind).label} needs an API key.")
        others = ProviderConfiguration.objects.filter(project=self.project).exclude(
            pk=self.instance.pk
        )
        if data.get("name") and others.filter(name=data["name"]).exists():
            self.add_error("name", "This project already has a provider with this name.")
        if data.get("is_active") and data.get("model_list"):
            taken = others.filter(is_active=True, model_names__overlap=data["model_list"])
            if taken.exists():
                self.add_error(
                    "model_list", "Another active provider of this project has one of these models."
                )
        return data

    def save(self, commit: bool = True) -> ProviderConfiguration:  # noqa: FBT001, FBT002
        provider = self.instance
        provider.project = self.project
        provider.model_names = self.cleaned_data["model_list"]
        if self.cleaned_data.get("remove_credential"):
            provider.encrypted_credential = provider.credential_hint = ""
        if self.cleaned_data["credential"]:
            provider.set_credential(self.cleaned_data["credential"])
        return super().save(commit)
