"""Read access to records, for keys with the scope ``audit:read``."""

from __future__ import annotations

from typing import Any, ClassVar, cast

from django.db.models import QuerySet
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import serializers
from rest_framework.generics import ListAPIView
from rest_framework.pagination import CursorPagination

from apps.api_keys.models import APIKey, Scope
from apps.audit.models import AuditEntry, ScanRecord
from apps.audit.views import (
    AuditFilterForm,
    ScanFilterForm,
    audit_entries,
    audit_row,
    scan_records,
    scan_row,
)
from apps.organizations.models import Organization


class Pagination(CursorPagination):
    """Stable while new records arrive at the front."""

    page_size = 100
    ordering = ("-created_at", "-pk")


class ScanRowSerializer(serializers.Serializer[ScanRecord]):
    time = serializers.DateTimeField()
    request_id = serializers.CharField()
    project = serializers.CharField()
    api_key = serializers.CharField(allow_null=True, help_text="Public prefix of the key.")
    source = serializers.CharField()  # type: ignore[assignment]
    scan_type = serializers.CharField()
    decision = serializers.CharField()
    evaluated_decision = serializers.CharField()
    risk_score = serializers.IntegerField()
    risk_level = serializers.CharField()
    categories = serializers.ListField(child=serializers.CharField())
    finding_count = serializers.IntegerField()
    policy = serializers.CharField()
    detector_versions = serializers.DictField()
    scan_complete = serializers.BooleanField()
    duration_ms = serializers.FloatField()
    provider = serializers.CharField(allow_null=True)
    model = serializers.CharField(allow_null=True)
    reference = serializers.DictField()

    def to_representation(self, instance: ScanRecord) -> dict[str, Any]:
        return scan_row(instance)


class AuditRowSerializer(serializers.Serializer[AuditEntry]):
    time = serializers.DateTimeField()
    event = serializers.CharField()
    actor = serializers.CharField(allow_null=True)
    actor_id = serializers.UUIDField(allow_null=True)
    api_key_id = serializers.UUIDField(allow_null=True)
    request_id = serializers.CharField(allow_null=True)
    details = serializers.DictField()

    def to_representation(self, instance: AuditEntry) -> dict[str, Any]:
        return audit_row(instance)


_DATES = [
    OpenApiParameter("since", str, description="First day, as YYYY-MM-DD."),
    OpenApiParameter("until", str, description="Last day, as YYYY-MM-DD."),
]


class _RecordListView(ListAPIView[Any]):
    required_scopes: ClassVar[tuple[Scope, ...]] = (Scope.AUDIT_READ,)
    pagination_class = Pagination

    @property
    def organization(self) -> Organization:
        return cast(APIKey, self.request.auth).project.organization


class ScanLogView(_RecordListView):
    serializer_class = ScanRowSerializer

    @extend_schema(
        summary="List scan records",
        description="Outcomes of scans, newest first. They never include the scanned content.",
        tags=["Audit"],
        parameters=[
            *_DATES,
            *(
                OpenApiParameter(name, str)
                for name in ("decision", "scan_type", "category", "source", "request_id")
            ),
        ],
    )
    def get(self, *args: Any, **kwargs: Any) -> Any:
        return super().get(*args, **kwargs)

    def get_queryset(self) -> QuerySet[ScanRecord]:
        if getattr(self, "swagger_fake_view", False):
            return ScanRecord.objects.none()
        form = ScanFilterForm(self.request.query_params, organization=self.organization)
        return form.apply(scan_records(self.organization))


class ChangeLogView(_RecordListView):
    serializer_class = AuditRowSerializer

    @extend_schema(
        summary="List management changes",
        description="Changes to members, projects, keys, providers and policies, newest first.",
        tags=["Audit"],
        parameters=[*_DATES, OpenApiParameter("event", str)],
    )
    def get(self, *args: Any, **kwargs: Any) -> Any:
        return super().get(*args, **kwargs)

    def get_queryset(self) -> QuerySet[AuditEntry]:
        if getattr(self, "swagger_fake_view", False):
            return AuditEntry.objects.none()
        return AuditFilterForm(self.request.query_params).apply(audit_entries(self.organization))
