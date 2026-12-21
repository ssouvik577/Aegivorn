"""Adding, changing and checking webhooks of a project."""

from __future__ import annotations

from typing import Any

from django import forms
from django.contrib import messages
from django.db import transaction
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from django.views.generic import FormView, ListView

from apps.audit.services import record_event
from apps.core.htmx import ModalFormMixin
from apps.organizations.permissions import Permission
from apps.projects.views import ProjectAccessMixin
from apps.webhooks import client, services
from apps.webhooks.models import SUBSCRIBABLE, WebhookConfiguration, WebhookDelivery

MAX_PER_PROJECT = 10


class WebhookForm(forms.Form):
    url = forms.CharField(
        max_length=500,
        label="Address",
        widget=forms.TextInput(attrs={"spellcheck": "false", "autocomplete": "off"}),
        help_text="A public https address. Others must be permitted by the operator.",
    )
    events = forms.MultipleChoiceField(
        choices=SUBSCRIBABLE,
        widget=forms.CheckboxSelectMultiple,
        help_text="Messages carry identifiers and kinds of threat, never scanned text.",
    )
    is_active = forms.BooleanField(required=False, initial=True, label="Active")

    def clean_url(self) -> str:
        return client.clean_url(self.cleaned_data["url"])


class WebhookMixin(ProjectAccessMixin, ModalFormMixin):
    required_permission = Permission.WEBHOOK_MANAGE

    def get_cancel_url(self) -> str:
        return self.project.get_absolute_url()

    def find(self) -> WebhookConfiguration:
        return get_object_or_404(
            WebhookConfiguration.objects.filter(project=self.project),
            pk=self.kwargs["webhook_id"],  # type: ignore[attr-defined]
        )

    def record(self, event: str, webhook: WebhookConfiguration) -> None:
        record_event(
            event,
            actor_id=self.request.user.pk,
            organization_id=self.organization.pk,
            project_id=self.project.pk,
            webhook_id=webhook.pk,
            host=webhook.host,
            is_active=webhook.is_active,
        )


@method_decorator(never_cache, name="dispatch")
class WebhookCreateView(WebhookMixin, FormView[WebhookForm]):
    form_class = WebhookForm
    title = "New webhook"
    submit_label = "Create webhook"

    def form_valid(self, form: WebhookForm) -> HttpResponse:
        if self.project.webhooks.count() >= MAX_PER_PROJECT:
            form.add_error(None, f"A project can have {MAX_PER_PROJECT} webhooks.")
            return self.form_invalid(form)
        with transaction.atomic():
            webhook, secret = services.create(
                project=self.project,
                url=form.cleaned_data["url"],
                events=form.cleaned_data["events"],
                is_active=form.cleaned_data["is_active"],
            )
            self.record("webhook_created", webhook)
        kind = "modal" if getattr(self.request, "htmx", None) else "page"
        context = self.get_context_data(secret=secret, title="Copy the signing secret")
        return render(self.request, f"webhooks/issued_{kind}.html", context)


class WebhookEditView(WebhookMixin, FormView[WebhookForm]):
    form_class = WebhookForm
    title = "Edit webhook"

    def get_initial(self) -> dict[str, Any]:
        webhook = self.find()
        return {"url": webhook.url, "events": webhook.events, "is_active": webhook.is_active}

    def form_valid(self, form: WebhookForm) -> HttpResponse:
        webhook = self.find()
        webhook.url = form.cleaned_data["url"]
        webhook.events = form.cleaned_data["events"]
        webhook.is_active = form.cleaned_data["is_active"]
        with transaction.atomic():
            webhook.save()
            self.record("webhook_updated", webhook)
        messages.success(self.request, "Webhook updated.")
        return redirect(self.project)


class WebhookActionView(WebhookMixin, FormView[forms.Form]):
    """A question about one webhook."""

    form_class = forms.Form

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        self.find()
        return super().get(request, *args, **kwargs)


class WebhookDeleteView(WebhookActionView):
    title = "Remove webhook"
    submit_label = "Remove webhook"
    destructive = True
    description = "Messages that are still waiting are not sent."

    def form_valid(self, form: forms.Form) -> HttpResponse:
        webhook = self.find()
        with transaction.atomic():
            self.record("webhook_deleted", webhook)
            webhook.delete()
        messages.success(self.request, "Webhook removed.")
        return redirect(self.project)


class WebhookTestView(WebhookActionView):
    title = "Send a test"
    submit_label = "Send"
    description = "Sends a message of type webhook.test. The result appears under Deliveries."

    def form_valid(self, form: forms.Form) -> HttpResponse:
        webhook = self.find()
        if not webhook.is_active:
            form.add_error(None, "Activate the webhook first.")
            return self.form_invalid(form)
        with transaction.atomic():
            services.send_test(webhook)
        return redirect(
            "webhooks:deliveries", self.organization.slug, self.project.slug, webhook.pk
        )


class DeliveryListView(ProjectAccessMixin, ListView[WebhookDelivery]):
    template_name = "webhooks/deliveries.html"
    context_object_name = "deliveries"
    paginate_by = 50
    required_permission = Permission.WEBHOOK_VIEW

    def get_queryset(self) -> Any:
        self.webhook = get_object_or_404(
            WebhookConfiguration.objects.filter(project=self.project),
            pk=self.kwargs["webhook_id"],
        )
        return self.webhook.deliveries.all()

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        return super().get_context_data(**kwargs) | {"webhook": self.webhook}
