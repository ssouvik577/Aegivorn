"""Detection rules: those that ship with Aegivorn, and the organization's own."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from django import forms
from django.conf import settings
from django.contrib import messages
from django.db import transaction
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils import timezone
from django.views.generic import CreateView, FormView, TemplateView, UpdateView

from aegivorn_engine.rules.loader import RuleSet, load_rules
from apps.audit.services import record_event
from apps.core.htmx import ModalFormMixin
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.permissions import Permission
from apps.rules import services
from apps.rules.models import SCAN_TYPES, CustomSecurityRule, ProtectedContent


@lru_cache(maxsize=1)
def builtin_rules() -> list[RuleSet]:
    """Rule files only. Some detectors also have checks written in code."""
    return [load_rules(path) for path in sorted(settings.SECURITY_RULES_DIR.glob("*.yaml"))]


class RuleListView(OrganizationAccessMixin, TemplateView):
    template_name = "rules/list.html"
    required_permission = Permission.POLICY_VIEW

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        return super().get_context_data(**kwargs) | {
            "rules": CustomSecurityRule.objects.filter(
                organization=self.organization, deleted_at=None
            ),
            "protected": ProtectedContent.objects.filter(organization=self.organization).defer(
                "fingerprints"
            ),
            "builtin": builtin_rules(),
        }


class RuleForm(forms.ModelForm[CustomSecurityRule]):
    scan_types = forms.MultipleChoiceField(
        choices=SCAN_TYPES, widget=forms.CheckboxSelectMultiple, label="Applies to"
    )

    class Meta:
        model = CustomSecurityRule
        fields = [
            "name",
            "pattern",
            "case_sensitive",
            "finding_type",
            "category",
            "severity",
            "confidence",
            "scan_types",
            "enabled",
        ]
        widgets = {
            "pattern": forms.Textarea(
                attrs={"rows": 3, "spellcheck": "false", "class": "font-mono"}
            ),
            "confidence": forms.NumberInput(attrs={"step": "0.05", "min": "0", "max": "1"}),
        }


class RuleMixin(OrganizationAccessMixin, ModalFormMixin):
    required_permission = Permission.POLICY_MANAGE

    def get_cancel_url(self) -> str:
        return reverse("rules:list", args=[self.organization.slug])

    def find(self) -> CustomSecurityRule:
        return get_object_or_404(
            CustomSecurityRule.objects.filter(organization=self.organization, deleted_at=None),
            pk=self.kwargs["rule_id"],  # type: ignore[attr-defined]
        )

    def record(self, event: str, rule: CustomSecurityRule) -> None:
        record_event(
            event,
            actor_id=self.request.user.pk,
            organization_id=self.organization.pk,
            rule=rule.identifier,
            type=rule.finding_type,
            enabled=rule.enabled,
        )

    def record_protection(self, event: str, content: ProtectedContent) -> None:
        record_event(
            event,
            actor_id=self.request.user.pk,
            organization_id=self.organization.pk,
            content_id=content.pk,
            classification=content.classification,
        )


class RuleCreateView(RuleMixin, CreateView[CustomSecurityRule, RuleForm]):
    model = CustomSecurityRule
    form_class = RuleForm
    title = "New detection rule"
    submit_label = "Create rule"
    description = "Takes effect immediately in all projects, unless you switch it off below."

    def get_initial(self) -> dict[str, Any]:
        return super().get_initial() | {"scan_types": [value for value, _ in SCAN_TYPES]}

    def form_valid(self, form: RuleForm) -> HttpResponse:
        rule = form.save(commit=False)
        try:
            with transaction.atomic():
                services.add(rule, self.organization)
                self.record("rule_created", rule)
        except services.RuleLimitError:
            form.add_error(None, f"An organization can have {services.MAX_RULES} rules.")
            return self.form_invalid(form)
        messages.success(self.request, f"Rule {rule.identifier} created.")
        return redirect(self.get_cancel_url())


class RuleEditView(RuleMixin, UpdateView[CustomSecurityRule, RuleForm]):
    model = CustomSecurityRule
    form_class = RuleForm
    title = "Edit detection rule"
    description = "Takes effect immediately in all projects."

    def get_object(self, queryset: Any = None) -> CustomSecurityRule:
        return self.find()

    def form_valid(self, form: RuleForm) -> HttpResponse:
        with transaction.atomic():
            rule = form.save()
            self.record("rule_updated", rule)
        messages.success(self.request, f"Rule {rule.identifier} updated.")
        return redirect(self.get_cancel_url())


class RuleDeleteView(RuleMixin, FormView[forms.Form]):
    form_class = forms.Form
    title = "Delete detection rule"
    submit_label = "Delete rule"
    destructive = True

    def get_description(self) -> str:
        return f"{self.find()} stops working in all projects immediately."

    def form_valid(self, form: forms.Form) -> HttpResponse:
        rule = self.find()
        with transaction.atomic():
            rule.deleted_at = timezone.now()
            rule.save(update_fields=["deleted_at", "updated_at"])
            self.record("rule_deleted", rule)
        messages.success(self.request, "Rule deleted.")
        return redirect(self.get_cancel_url())


class ProtectForm(forms.ModelForm[ProtectedContent]):
    text = forms.CharField(
        max_length=100_000,
        widget=forms.Textarea(attrs={"rows": 8, "spellcheck": "false"}),
        help_text=(
            "At least eight words. Only hashes are stored: the text cannot be shown again, so keep "
            "your own copy. Copied passages are recognized, reworded or translated ones are not."
        ),
    )
    scan_types = forms.MultipleChoiceField(
        choices=SCAN_TYPES,
        widget=forms.CheckboxSelectMultiple,
        label="Look for it in",
        initial=["MODEL_OUTPUT", "TOOL_CALL"],
        help_text="Do not choose user input for a system prompt that is sent through the gateway.",
    )

    class Meta:
        model = ProtectedContent
        fields = ["name", "classification", "scan_types"]

    field_order = ["name", "text", "classification", "scan_types"]

    def clean_text(self) -> bytes:
        hashes = services.hashes_of(self.cleaned_data["text"])
        if not hashes:
            raise forms.ValidationError(
                "Shorter than eight words. Use restricted terms in the policy instead."
            )
        self.instance.fingerprints = hashes
        self.instance.word_count = len(self.cleaned_data["text"].split())
        return hashes


class ProtectView(RuleMixin, CreateView[ProtectedContent, ProtectForm]):
    model = ProtectedContent
    form_class = ProtectForm
    title = "Protect a text"
    submit_label = "Protect"
    description = "For example a system prompt, or a passage of a confidential document."

    def form_valid(self, form: ProtectForm) -> HttpResponse:
        content = form.save(commit=False)
        try:
            with transaction.atomic():
                services.protect(content, self.organization)
                self.record_protection("protected_content_added", content)
        except services.RuleLimitError:
            form.add_error(None, f"An organization can protect {services.MAX_PROTECTED} texts.")
            return self.form_invalid(form)
        messages.success(self.request, "The text is protected.")
        return redirect(self.get_cancel_url())


class UnprotectView(RuleMixin, FormView[forms.Form]):
    form_class = forms.Form
    title = "End protection"
    submit_label = "End protection"
    destructive = True

    def find_content(self) -> ProtectedContent:
        return get_object_or_404(
            ProtectedContent.objects.filter(organization=self.organization),
            pk=self.kwargs["content_id"],
        )

    def get_description(self) -> str:
        return f"Passages of “{self.find_content()}” are no longer recognized."

    def form_valid(self, form: forms.Form) -> HttpResponse:
        content = self.find_content()
        with transaction.atomic():
            self.record_protection("protected_content_removed", content)
            content.delete()
        messages.success(self.request, "Protection ended.")
        return redirect(self.get_cancel_url())
