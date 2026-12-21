"""Incident pages."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from django import forms
from django.contrib import messages
from django.db import IntegrityError
from django.db.models import QuerySet
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.views.generic import DetailView, FormView, ListView

from aegivorn_engine import Severity, ThreatCategory
from apps.accounts.models import User
from apps.audit import origins
from apps.audit.models import ScanRecord, ScanSource
from apps.audit.origins import Origin
from apps.core.htmx import ModalFormMixin, PartialListMixin
from apps.core.labels import labels
from apps.documents.models import DocumentScan
from apps.incidents import services
from apps.incidents.models import (
    ACTIVE,
    IncidentOccurrence,
    IncidentStatus,
    SecurityIncident,
)
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.models import Organization
from apps.organizations.permissions import Permission
from apps.projects.models import Project

MAX_PLACES = 5


class IncidentFilterForm(forms.Form):
    """Invalid values are ignored, so that an edited address still shows the page."""

    status = forms.ChoiceField(
        required=False,
        choices=[("", "Not closed"), ("all", "Any"), *IncidentStatus.choices],
    )
    severity = forms.ChoiceField(required=False, choices=[("", "Any"), *labels(Severity)])
    category = forms.ChoiceField(
        required=False, choices=[("", "Any"), *labels(ThreatCategory)], label="Threat"
    )
    project = forms.ModelChoiceField(Project.objects.none(), required=False, empty_label="Any")

    def __init__(self, *args: Any, organization: Organization, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        field = self.fields["project"]
        assert isinstance(field, forms.ModelChoiceField)  # noqa: S101  # nosec B101
        field.queryset = Project.objects.for_organization(organization)

    def apply(self, incidents: QuerySet[SecurityIncident]) -> QuerySet[SecurityIncident]:
        self.is_valid()
        values = self.cleaned_data
        status = values.get("status")
        if not status:
            incidents = incidents.filter(status__in=ACTIVE)
        elif status != "all":
            incidents = incidents.filter(status=status)
        for name in ("severity", "category", "project"):
            if value := values.get(name):
                incidents = incidents.filter(**{name: value})
        return incidents


class IncidentAccessMixin(OrganizationAccessMixin):
    def find(self) -> SecurityIncident:
        return get_object_or_404(
            SecurityIncident.objects.for_organization(self.organization).select_related(
                "project__organization", "assignee"
            ),
            pk=self.kwargs["incident_id"],  # type: ignore[attr-defined]
        )


class IncidentListView(OrganizationAccessMixin, PartialListMixin, ListView[SecurityIncident]):
    template_name = "incidents/list.html"
    list_template_name = "incidents/partials/table.html"
    list_id = "incident-list"
    context_object_name = "incidents"
    paginate_by = 50
    required_permission = Permission.EVENT_VIEW

    @property
    def filters(self) -> IncidentFilterForm:
        return IncidentFilterForm(self.request.GET, organization=self.organization)

    def get_queryset(self) -> Any:
        incidents = SecurityIncident.objects.for_organization(self.organization)
        return self.filters.apply(incidents).select_related("project__organization", "assignee")

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        shown = list(context["incidents"])
        newest = {
            occurrence.incident_id: occurrence.scan
            for occurrence in IncidentOccurrence.objects.filter(incident__in=shown)
            .order_by("incident_id", "-id")
            .distinct("incident_id")
            .select_related("scan__api_key")
        }
        origins.attach(newest.values(), self.organization)
        for incident in shown:
            incident.latest = newest.get(incident.pk)
        return context | {"incidents": shown, "filters": self.filters}


class IncidentDetailView(IncidentAccessMixin, DetailView[SecurityIncident]):
    template_name = "incidents/detail.html"
    context_object_name = "incident"
    required_permission = Permission.EVENT_VIEW

    def get_object(self, queryset: Any = None) -> SecurityIncident:
        return self.find()

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        occurrences = self.object.occurrence_list.select_related("scan__api_key")
        scans = [o.scan for o in occurrences.prefetch_related("scan__findings")[:50]]
        origins.attach(scans, self.organization)
        places = _places(scans)
        return super().get_context_data(**kwargs) | {
            "scans": scans,
            "findings": [
                item | {"places": places.get(item["type"], [])} for item in self.object.findings
            ],
        }


def _places(scans: list[ScanRecord]) -> dict[str, list[tuple[Origin, str]]]:
    """For each kind of finding where it was: the origin, and the place within a file."""
    reports = {
        scan.request_id: scan.report
        for scan in DocumentScan.objects.filter(
            request_id__in=[scan.request_id for scan in scans if scan.source == ScanSource.DOCUMENT]
        )
    }
    # Dictionaries rather than sets, because they keep the order.
    found: dict[str, dict[tuple[Origin, str], None]] = defaultdict(dict)
    for scan in scans:
        listed = (reports.get(scan.request_id) or {}).get("findings")
        if listed is None:
            listed = [{"type": finding.type} for finding in scan.findings.all()]
        for item in listed:
            found[item["type"]][scan.origin, item.get("location") or ""] = None
    return {kind: list(places)[:MAX_PLACES] for kind, places in found.items()}


class IncidentForm(forms.Form):
    status = forms.ChoiceField(choices=IncidentStatus.choices)
    assignee = forms.ModelChoiceField(
        User.objects.none(), required=False, empty_label="Nobody", label="Assigned to"
    )
    notes = forms.CharField(
        required=False,
        max_length=5000,
        widget=forms.Textarea(attrs={"rows": 5}),
        help_text="What you found out and did. Do not paste the original text or credentials.",
    )

    def __init__(self, *args: Any, organization: Organization, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        field = self.fields["assignee"]
        assert isinstance(field, forms.ModelChoiceField)  # noqa: S101  # nosec B101
        field.queryset = User.objects.filter(memberships__organization=organization).order_by(
            "email"
        )


class IncidentUpdateView(IncidentAccessMixin, ModalFormMixin, FormView[IncidentForm]):
    form_class = IncidentForm
    required_permission = Permission.INCIDENT_MANAGE
    title = "Update incident"
    description = (
        "Marking an incident as a false positive changes no rule and no policy. To detect less, "
        "edit the policy yourself."
    )

    def get_form_kwargs(self) -> dict[str, Any]:
        return super().get_form_kwargs() | {"organization": self.organization}

    def get_initial(self) -> dict[str, Any]:
        incident = self.find()
        return {
            "status": incident.status,
            "assignee": incident.assignee_id,
            "notes": incident.notes,
        }

    def get_cancel_url(self) -> str:
        return self.find().get_absolute_url()

    def form_valid(self, form: IncidentForm) -> HttpResponse:
        incident, data = self.find(), form.cleaned_data
        try:
            services.update(
                incident,
                status=IncidentStatus(data["status"]),
                assignee_id=data["assignee"].pk if data["assignee"] else None,
                notes=data["notes"],
                actor_id=self.request.user.pk,
            )
        except IntegrityError:
            form.add_error("status", "A newer incident of this kind is still open. Use that one.")
            return self.form_invalid(form)
        messages.success(self.request, "Incident updated.")
        return redirect(incident)
