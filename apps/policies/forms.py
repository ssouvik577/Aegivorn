"""Editing policies, through fields or as YAML."""

from __future__ import annotations

from typing import Any

import yaml
from django import forms

from aegivorn_engine.core.schemas import Decision, RedactionStrategy
from aegivorn_engine.policies.schema import (
    DOCUMENT_DETECTORS,
    SANITIZABLE,
    PolicyDocument,
    PolicyError,
    PolicyMode,
    parse_policy,
    policy_from_data,
)
from aegivorn_engine.scanners.file_types import FileType
from aegivorn_engine.tools.policy import ToolsPolicy
from apps.providers.models import Kind

DETECTORS = {
    "prompt_injection": "Prompt injection",
    "jailbreak": "Jailbreak",
    "pii": "Personal data",
    "secrets": "Secrets",
    "restricted_terms": "Restricted terms",
    "custom_rules": "Your own rules",
    "protected_content": "Protected texts",
    "obfuscation": "Obfuscation",
    "document_malware": "Files: malware",
    "document_structure": "Files: macros, scripts, disguises",
}
_ACTION_LABELS = {
    Decision.ALLOW: "Ignore",
    Decision.FLAG: "Flag",
    Decision.SANITIZE: "Mask",
    Decision.REQUIRE_APPROVAL: "Hold for approval",
    Decision.BLOCK: "Block",
    Decision.QUARANTINE: "Quarantine",
}
_MODE_LABELS = {
    PolicyMode.ENFORCEMENT: "Enforcement: apply decisions",
    PolicyMode.MONITOR: "Monitor: report only, let everything pass",
    PolicyMode.STRICT: "Strict: act on weak findings, block if any detector fails",
}


def _actions(detector: str) -> list[tuple[str, str]]:
    return [
        (decision.value, label)
        for decision, label in _ACTION_LABELS.items()
        if (decision is not Decision.SANITIZE or detector in SANITIZABLE)
        and (decision is not Decision.QUARANTINE or detector in DOCUMENT_DETECTORS)
    ]


def _tools_to_yaml(policy: ToolsPolicy) -> str:
    """Only what differs from the defaults, and always what decides: easier to edit."""
    data = {
        "unknown_tools": policy.unknown_tools.value.lower(),
        "tools": {
            name: {"operation": rule.operation.value}
            | rule.model_dump(mode="json", exclude_defaults=True)
            for name, rule in policy.tools.items()
        },
    }
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


class PolicyForm(forms.Form):
    """The settings most people need. Everything else is kept from the base document."""

    name = forms.SlugField(max_length=60, help_text="Small letters, digits and hyphens.")
    description = forms.CharField(max_length=300, required=False)
    mode = forms.ChoiceField(choices=[(mode.value, label) for mode, label in _MODE_LABELS.items()])
    pii_strategy = forms.ChoiceField(
        label="Mask personal data by",
        choices=[
            (RedactionStrategy.REPLACE.value, "Placeholder: [EMAIL_1]"),
            (RedactionStrategy.PSEUDONYMIZE.value, "Stable pseudonym: [EMAIL_3f9c…]"),
            (RedactionStrategy.PARTIAL_MASK.value, "Last four characters: ********.com"),
            (RedactionStrategy.MASK.value, "Asterisks: ********"),
            (RedactionStrategy.REDACT.value, "Label: [REDACTED]"),
        ],
    )
    block_threshold = forms.IntegerField(min_value=1, max_value=100, label="Block from risk score")
    review_threshold = forms.IntegerField(min_value=1, max_value=100, label="Flag from risk score")
    restricted_keywords = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text="One per line, at least three letters. Case does not matter.",
    )
    allowed_providers = forms.MultipleChoiceField(
        choices=Kind.choices, widget=forms.CheckboxSelectMultiple
    )
    max_prompt_characters = forms.IntegerField(
        min_value=1, max_value=200_000, label="Longest prompt, in characters"
    )
    retention_days = forms.IntegerField(
        min_value=1, max_value=3650, label="Keep scan records for, in days"
    )
    allowed_types = forms.MultipleChoiceField(
        choices=[(file_type.value, file_type.value.upper()) for file_type in FileType],
        widget=forms.CheckboxSelectMultiple,
        label="File types that may be uploaded",
    )
    max_size_mb = forms.IntegerField(min_value=1, max_value=20, label="Largest file, in MB")
    file_retention_days = forms.IntegerField(
        min_value=1, max_value=365, label="Delete uploaded files after, in days"
    )
    malware_required = forms.BooleanField(
        required=False,
        label="Require the malware check",
        help_text="Without it, files can be approved although no scanner examined them.",
    )
    incidents_enabled = forms.BooleanField(
        required=False, label="Open incidents for serious threats"
    )
    incident_min_risk = forms.IntegerField(
        min_value=0,
        max_value=100,
        label="Open an incident from risk score",
        help_text="Malicious files always open one.",
    )
    tools = forms.CharField(
        label="Tools of AI agents, as YAML",
        max_length=100_000,
        required=False,
        strip=False,
        widget=forms.Textarea(attrs={"rows": 12, "spellcheck": "false", "class": "font-mono"}),
        help_text="Tools that are not listed are refused. docs/agent-tools.md explains the fields.",
    )
    note = forms.CharField(max_length=200, required=False, help_text="What changed, and why.")
    activate = forms.BooleanField(
        required=False, label="Activate immediately for all projects that use this policy"
    )

    def __init__(
        self, *args: Any, base: PolicyDocument, editing: bool = False, **kwargs: Any
    ) -> None:
        kwargs["initial"] = self._initial(base, editing=editing) | (kwargs.get("initial") or {})
        super().__init__(*args, **kwargs)
        self.base = base
        self.document: PolicyDocument | None = None
        for key, label in DETECTORS.items():
            self.fields[f"{key}_enabled"] = forms.BooleanField(required=False, label=label)
            self.fields[f"{key}_action"] = forms.ChoiceField(
                choices=_actions(key), label=f"{label}: action"
            )
            self.fields[f"{key}_threshold"] = forms.FloatField(
                min_value=0,
                max_value=1,
                label=f"{label}: least confidence",
                widget=forms.NumberInput(attrs={"step": "0.05"}),
            )
        if editing:
            self.fields["name"].disabled = True
        else:
            del self.fields["activate"]

    @staticmethod
    def _initial(base: PolicyDocument, *, editing: bool) -> dict[str, Any]:
        initial: dict[str, Any] = {
            "name": base.name if editing else "",
            "description": base.description if editing else "",
            "mode": base.mode.value,
            "pii_strategy": base.detectors["pii"].strategy.value
            if "pii" in base.detectors
            else RedactionStrategy.REPLACE.value,
            "block_threshold": base.risk.block_threshold,
            "review_threshold": base.risk.review_threshold,
            "restricted_keywords": "\n".join(base.restricted_keywords),
            "allowed_providers": [kind.value for kind in base.allowed_providers],
            "max_prompt_characters": base.limits.max_prompt_characters,
            "retention_days": base.logging.retention_days,
            "allowed_types": [file_type.value for file_type in base.documents.allowed_types],
            "max_size_mb": base.documents.max_size_mb,
            "file_retention_days": base.documents.file_retention_days,
            "incidents_enabled": base.incidents.enabled,
            "incident_min_risk": base.incidents.min_risk_score,
            "tools": _tools_to_yaml(base.tools),
            "malware_required": base.effective_detectors["document_malware"].mandatory,
        }
        for key in DETECTORS:
            detector = base.effective_detectors.get(key)
            initial[f"{key}_enabled"] = detector is not None and detector.enabled
            initial[f"{key}_action"] = detector.action.value if detector else Decision.BLOCK.value
            initial[f"{key}_threshold"] = detector.threshold if detector else 0.7
        return initial

    def detector_rows(self) -> list[dict[str, Any]]:
        return [
            {
                "label": label,
                "enabled": self[f"{key}_enabled"],
                "action": self[f"{key}_action"],
                "threshold": self[f"{key}_threshold"],
            }
            for key, label in DETECTORS.items()
        ]

    def general_fields(self) -> list[forms.BoundField]:
        rows = {f"{key}_{part}" for key in DETECTORS for part in ("enabled", "action", "threshold")}
        return [field for field in self if field.name not in rows]

    def clean_tools(self) -> Any:
        try:
            return yaml.safe_load(self.cleaned_data["tools"]) or {}
        except (yaml.YAMLError, ValueError, RecursionError):
            raise forms.ValidationError("This is not valid YAML.") from None

    def clean(self) -> dict[str, Any]:
        data = super().clean() or {}
        if not self.errors:
            try:
                self.document = policy_from_data(self._document_data(data))
            except PolicyError as exc:
                self.add_error(None, str(exc))
        return data

    def _document_data(self, data: dict[str, Any]) -> dict[str, Any]:
        content: dict[str, Any] = self.base.model_dump(mode="json")
        content["detectors"] = {
            key: detector.model_dump(mode="json")
            for key, detector in self.base.effective_detectors.items()
        }
        for key in DETECTORS:
            threshold = data[f"{key}_threshold"]
            detector = content["detectors"].get(key, {})
            flag = min(detector.get("flag_threshold", threshold), threshold)
            content["detectors"][key] = detector | {
                "enabled": data[f"{key}_enabled"],
                "action": data[f"{key}_action"],
                "threshold": threshold,
                "flag_threshold": flag,
            }
        content["detectors"]["pii"]["strategy"] = data["pii_strategy"]
        content["detectors"]["document_malware"]["mandatory"] = data["malware_required"]
        keywords = [line.strip() for line in data["restricted_keywords"].splitlines()]
        return content | {
            "name": data["name"],
            "description": data["description"],
            "mode": data["mode"],
            "risk": {
                "block_threshold": data["block_threshold"],
                "review_threshold": data["review_threshold"],
            },
            "restricted_keywords": list(dict.fromkeys(filter(None, keywords))),
            "allowed_providers": data["allowed_providers"],
            "documents": {
                "allowed_types": data["allowed_types"],
                "max_size_mb": data["max_size_mb"],
                "file_retention_days": data["file_retention_days"],
            },
            "tools": data["tools"],
            "incidents": content["incidents"]
            | {
                "enabled": data["incidents_enabled"],
                "min_risk_score": data["incident_min_risk"],
            },
            "limits": {"max_prompt_characters": data["max_prompt_characters"]},
            "logging": content["logging"] | {"retention_days": data["retention_days"]},
        }


class PolicyImportForm(forms.Form):
    yaml = forms.CharField(
        label="Policy as YAML",
        max_length=100_000,
        strip=False,
        widget=forms.Textarea(attrs={"rows": 18, "spellcheck": "false", "class": "font-mono"}),
    )
    note = forms.CharField(max_length=200, required=False, help_text="Where this comes from.")

    document: PolicyDocument

    def clean_yaml(self) -> str:
        text: str = self.cleaned_data["yaml"]
        try:
            self.document = parse_policy(text)
        except PolicyError as exc:
            raise forms.ValidationError(str(exc)) from None
        return text
