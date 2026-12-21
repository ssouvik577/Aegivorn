"""Security events, the audit log, and their export."""

from __future__ import annotations

import csv
import json
from collections.abc import Callable, Iterable, Iterator
from datetime import timedelta
from typing import Any, ClassVar

from django import forms
from django.core.exceptions import PermissionDenied
from django.db.models import QuerySet
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404
from django.views.generic import DetailView, ListView

from aegivorn_engine import Decision, ScanType, ThreatCategory
from apps.audit import origins
from apps.audit.models import AuditEntry, ScanRecord, ScanSource, UpstreamCall
from apps.audit.services import record_event
from apps.core.htmx import PartialListMixin
from apps.core.labels import labels
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.models import Organization
from apps.organizations.permissions import Permission
from apps.projects.models import Project

MAX_EXPORT_ROWS = 10_000


class DateRangeForm(forms.Form):
    """Invalid values are ignored, so that an edited address still shows the page."""

    since = forms.DateField(
        required=False, label="From", widget=forms.DateInput(attrs={"type": "date"})
    )
    until = forms.DateField(
        required=False, label="To", widget=forms.DateInput(attrs={"type": "date"})
    )

    def value(self, name: str) -> Any:
        self.is_valid()
        return self.cleaned_data.get(name)

    def apply(self, records: QuerySet[Any]) -> QuerySet[Any]:
        if since := self.value("since"):
            records = records.filter(created_at__date__gte=since)
        if until := self.value("until"):
            records = records.filter(created_at__date__lte=until)
        return records


class ScanFilterForm(DateRangeForm):
    request_id = forms.CharField(required=False, max_length=64, label="Request ID")
    decision = forms.ChoiceField(required=False, choices=[("", "Any"), *labels(Decision)])
    scan_type = forms.ChoiceField(
        required=False, choices=[("", "Any"), *labels(ScanType)], label="Type"
    )
    category = forms.ChoiceField(
        required=False, choices=[("", "Any"), *labels(ThreatCategory)], label="Threat"
    )
    source = forms.ChoiceField(required=False, choices=[("", "Any"), *ScanSource.choices])
    project = forms.ModelChoiceField(Project.objects.none(), required=False, empty_label="Any")

    field_order = [
        "request_id",
        "project",
        "decision",
        "category",
        "scan_type",
        "source",
        "since",
        "until",
    ]

    def __init__(self, *args: Any, organization: Organization, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        field = self.fields["project"]
        assert isinstance(field, forms.ModelChoiceField)  # noqa: S101  # nosec B101
        field.queryset = Project.objects.for_organization(organization)

    def apply(self, records: QuerySet[Any]) -> QuerySet[Any]:
        records = super().apply(records)
        for name in ("decision", "scan_type", "source", "project"):
            if value := self.value(name):
                records = records.filter(**{name: value})
        if request_id := self.value("request_id"):
            records = records.filter(request_id__startswith=request_id.strip())
        if category := self.value("category"):
            records = records.filter(findings__category=category).distinct()
        return records


class AuditFilterForm(DateRangeForm):
    event = forms.CharField(required=False, max_length=60)

    field_order = ["event", "since", "until"]

    def apply(self, records: QuerySet[Any]) -> QuerySet[Any]:
        records = super().apply(records)
        if event := self.value("event"):
            records = records.filter(event__icontains=event.strip())
        return records


def scan_row(record: ScanRecord) -> dict[str, Any]:
    return {
        "time": record.created_at.isoformat(),
        "request_id": record.request_id,
        "project": record.project.name,
        "api_key": record.api_key.prefix if record.api_key else None,
        "source": record.source,
        "scan_type": record.scan_type,
        "decision": record.decision,
        "evaluated_decision": record.evaluated_decision,
        "risk_score": record.risk_score,
        "risk_level": record.risk_level,
        "categories": sorted({finding.category for finding in record.findings.all()}),
        "finding_count": record.finding_count,
        "policy": f"{record.policy_name} v{record.policy_version}",
        "detector_versions": record.detector_versions,
        "scan_complete": record.scan_complete,
        "duration_ms": record.duration_ms,
        "provider": record.provider or None,
        "model": record.model or None,
        "reference": record.reference,
    }


def audit_row(entry: AuditEntry) -> dict[str, Any]:
    return {
        "time": entry.created_at.isoformat(),
        "event": entry.event,
        "actor": entry.actor.email if entry.actor else None,
        "actor_id": str(entry.actor_id) if entry.actor_id else None,
        "api_key_id": str(entry.api_key_id) if entry.api_key_id else None,
        "request_id": entry.request_id or None,
        "details": entry.details,
    }


def scan_records(organization: Organization) -> QuerySet[ScanRecord]:
    return (
        ScanRecord.objects.for_organization(organization)
        .select_related("project", "api_key")
        .prefetch_related("findings")
    )


def audit_entries(organization: Organization) -> QuerySet[AuditEntry]:
    return AuditEntry.objects.for_organization(organization).select_related("actor")


class _Echo:
    """Lets the csv module hand each line back instead of storing it."""

    def write(self, value: str) -> str:
        return value


def _cell(value: Any) -> Any:
    """Keep spreadsheets from running a cell as a formula."""
    if isinstance(value, (dict, list)):
        value = json.dumps(value)
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def _csv_lines(rows: Iterable[dict[str, Any]]) -> Iterator[str]:
    writer = csv.writer(_Echo())
    for index, row in enumerate(rows):
        if index == 0:
            yield writer.writerow(row)
        yield writer.writerow([_cell(value) for value in row.values()])


def _json_lines(rows: Iterable[dict[str, Any]]) -> Iterator[str]:
    yield "["
    for index, row in enumerate(rows):
        yield ("," if index else "") + "\n" + json.dumps(row)
    yield "\n]\n"


class ExportMixin:
    """``?export=csv`` or ``json`` downloads the newest rows that the filters select."""

    request: HttpRequest
    organization: Organization
    permissions: frozenset[Permission]
    export_name: ClassVar[str]
    to_row: ClassVar[Callable[[Any], dict[str, Any]]]

    def render_to_response(self, context: dict[str, Any], **kwargs: Any) -> Any:
        export = self.request.GET.get("export")
        if export not in ("csv", "json"):
            return super().render_to_response(context, **kwargs)  # type: ignore[misc]
        if Permission.AUDIT_VIEW not in self.permissions:
            raise PermissionDenied
        record_event(
            "records_exported",
            actor_id=self.request.user.pk,
            organization_id=self.organization.pk,
            records=self.export_name,
            format=export,
        )
        records = self.get_queryset()[:MAX_EXPORT_ROWS]  # type: ignore[attr-defined]
        rows = (type(self).to_row(record) for record in records)
        if export == "csv":
            response = HttpResponse("".join(_csv_lines(rows)), content_type="text/csv")
        else:
            response = HttpResponse("".join(_json_lines(rows)), content_type="application/json")
        response["Content-Disposition"] = f'attachment; filename="{self.export_name}.{export}"'
        response["Cache-Control"] = "no-store"
        return response


class EventListView(OrganizationAccessMixin, PartialListMixin, ExportMixin, ListView[ScanRecord]):
    template_name = "audit/events.html"
    list_template_name = "audit/partials/event_table.html"
    list_id = "event-list"
    context_object_name = "records"
    paginate_by = 50
    required_permission = Permission.EVENT_VIEW
    export_name = "security-events"
    to_row = scan_row

    @property
    def filters(self) -> ScanFilterForm:
        return ScanFilterForm(self.request.GET, organization=self.organization)

    def get_queryset(self) -> Any:
        return self.filters.apply(scan_records(self.organization))

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        origins.attach(context["records"], self.organization)
        return context | {"filters": self.filters}


class EventDetailView(OrganizationAccessMixin, DetailView[ScanRecord]):
    template_name = "audit/event_detail.html"
    context_object_name = "record"
    required_permission = Permission.EVENT_VIEW

    def get_object(self, queryset: Any = None) -> ScanRecord:
        return get_object_or_404(scan_records(self.organization), pk=self.kwargs["record_id"])

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        window = timedelta(days=1)
        related = scan_records(self.organization).filter(request_id=self.object.request_id)
        origins.attach([self.object], self.organization)
        return super().get_context_data(**kwargs) | {
            "related": related.exclude(pk=self.object.pk)[:10],
            "upstream": UpstreamCall.objects.filter(
                organization=self.organization,
                request_id=self.object.request_id,
                created_at__gte=self.object.created_at - window,
            ).first(),
        }


class AuditLogView(OrganizationAccessMixin, PartialListMixin, ExportMixin, ListView[AuditEntry]):
    template_name = "audit/log.html"
    list_template_name = "audit/partials/log_table.html"
    list_id = "audit-list"
    context_object_name = "entries"
    paginate_by = 50
    required_permission = Permission.AUDIT_VIEW
    export_name = "audit-log"
    to_row = audit_row

    @property
    def filters(self) -> AuditFilterForm:
        return AuditFilterForm(self.request.GET)

    def get_queryset(self) -> Any:
        return self.filters.apply(audit_entries(self.organization))

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        return super().get_context_data(**kwargs) | {"filters": self.filters}
