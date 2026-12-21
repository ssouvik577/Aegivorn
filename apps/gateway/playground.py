"""Security playground: paste text, see the decision and the reasons."""

from __future__ import annotations

import json
from typing import Any

from django import forms
from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.views.generic import FormView

from aegivorn_engine import ScanType
from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.engine import InjectionMode, PiiMode
from aegivorn_engine.policies.evaluator import DocumentPolicyEvaluator
from apps.core import ratelimit
from apps.gateway import engine
from apps.gateway.serializers import result_to_data
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.models import Organization
from apps.organizations.permissions import Permission
from apps.policies.models import PolicyVersion
from apps.policies.services import builtin_policies, evaluator_for

MAX_CHARACTERS = 20_000
MAX_FINDINGS_SHOWN = 50
MAX_VERSIONS = 100

SCAN_TYPES = [
    (ScanType.USER_INPUT.value, "User input"),
    (ScanType.MODEL_OUTPUT.value, "Model output"),
    (ScanType.RAG_CONTEXT.value, "Retrieved context"),
    (ScanType.TOOL_RESPONSE.value, "Tool response"),
]
DETECTORS = [
    ("prompt_injection", "Prompt injection"),
    ("jailbreak", "Jailbreak"),
    ("pii", "Personal data"),
    ("secrets", "Secrets"),
    ("restricted_terms", "Restricted terms"),
    ("custom_rules", "Your own rules"),
    ("protected_content", "Protected texts"),
    ("obfuscation", "Obfuscation"),
]


class PlaygroundForm(forms.Form):
    content = forms.CharField(
        max_length=MAX_CHARACTERS,
        strip=False,
        label="Text to scan",
        widget=forms.Textarea(attrs={"rows": 8, "spellcheck": "false"}),
        help_text="Scanned and then discarded: neither the text nor the result is stored.",
    )
    scan_type = forms.ChoiceField(
        choices=SCAN_TYPES, label="Treat as", initial=ScanType.USER_INPUT.value
    )
    policy = forms.ChoiceField()
    detectors = forms.MultipleChoiceField(
        choices=DETECTORS,
        widget=forms.CheckboxSelectMultiple,
        initial=[name for name, _ in DETECTORS],
    )

    def __init__(self, *args: Any, organization: Organization, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.versions = (
            PolicyVersion.objects.filter(policy__organization=organization)
            .select_related("policy")
            .order_by("policy__name", "-number")
        )
        choices = [
            (name, f"{name} (built in, {policy.document.mode.value})")
            for name, policy in builtin_policies().items()
        ]
        choices += [
            (
                str(version.pk),
                f"{version.policy.name} v{version.number}"
                + (" (active)" if version.pk == version.policy.active_version_id else ""),
            )
            for version in self.versions[:MAX_VERSIONS]
        ]
        self.fields["policy"].choices = choices  # type: ignore[attr-defined]

    def selected_policy(self) -> DocumentPolicyEvaluator:
        choice = self.cleaned_data["policy"]
        builtin = builtin_policies().get(choice)
        return builtin or evaluator_for(self.versions.get(pk=choice))


class PlaygroundView(OrganizationAccessMixin, FormView[PlaygroundForm]):
    template_name = "playground/page.html"
    form_class = PlaygroundForm
    required_permission = Permission.PLAYGROUND_USE

    def get_template_names(self) -> list[str]:
        if getattr(self.request, "htmx", None):
            return ["playground/partials/panel.html"]
        return [self.template_name]

    def get_form_kwargs(self) -> dict[str, Any]:
        return super().get_form_kwargs() | {"organization": self.organization}

    def get_initial(self) -> dict[str, Any]:
        return super().get_initial() | {"policy": self.request.GET.get("policy")}

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        return super().get_context_data(**kwargs) | {
            "names_unsupported": settings.PII_MODE == PiiMode.PATTERNS,
            "rules_only": settings.INJECTION_MODE == InjectionMode.RULES,
        }

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        limit, window = settings.PLAYGROUND_LIMIT_PER_USER
        try:
            allowed = ratelimit.hit(
                "playground", str(request.user.pk), limit=limit, window_seconds=window
            ).allowed
        except ratelimit.RateLimiterUnavailableError:
            return self._refuse("The playground is temporarily unavailable.")
        if not allowed:
            return self._refuse("Too many scans. Wait a minute and try again.")
        return super().post(request, *args, **kwargs)

    def form_valid(self, form: PlaygroundForm) -> HttpResponse:
        data = form.cleaned_data
        scan_type = ScanType(data["scan_type"])
        try:
            selected = form.selected_policy()
            effective = selected.document.effective_detectors
            if not any(name in effective and effective[name].enabled for name in data["detectors"]):
                return self._refuse("These detectors are switched off in the policy.")
            policy = selected.restricted_to(data["detectors"])
            result = engine.scan(
                scan_type=scan_type,
                segments=[engine.segment(data["content"], scan_type)],
                organization_id=self.organization.pk,
                policy=policy,
            )
        except EngineError:
            return self._refuse("The scan failed. Treat the text as unsafe.")
        response = result_to_data(result)
        return self.render_to_response(
            self.get_context_data(
                form=form,
                result=response,
                findings=response["findings"][:MAX_FINDINGS_SHOWN],
                hidden_findings=max(0, len(response["findings"]) - MAX_FINDINGS_SHOWN),
                original=data["content"],
                response_json=json.dumps(response, indent=2, ensure_ascii=False),
            )
        )

    def form_invalid(self, form: PlaygroundForm) -> HttpResponse:
        return self.render_to_response(self.get_context_data(form=form), status=422)

    def _refuse(self, message: str) -> HttpResponse:
        form = self.get_form()
        form.add_error(None, message)
        return self.form_invalid(form)
