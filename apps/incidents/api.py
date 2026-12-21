"""Incidents of the calling key's project."""

from __future__ import annotations

from typing import Any, cast
from uuid import UUID

from django.db import IntegrityError
from django.db.models import QuerySet
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import serializers
from rest_framework.generics import ListAPIView
from rest_framework.pagination import CursorPagination
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.api_keys.models import APIKey, Scope
from apps.core.api import ErrorSerializer
from apps.incidents import services
from apps.incidents.models import IncidentStatus, SecurityIncident
from apps.organizations.models import OrganizationMembership

ERRORS = dict.fromkeys((400, 401, 403, 404, 429, 503), ErrorSerializer)


class EvidenceSerializer(serializers.Serializer[dict[str, Any]]):
    type = serializers.CharField()
    severity = serializers.CharField()
    evidence = serializers.CharField(allow_null=True, help_text="Redacted.")
    explanation = serializers.CharField(allow_null=True)
    action = serializers.CharField()


class IncidentSerializer(serializers.ModelSerializer[SecurityIncident]):
    project_id = serializers.UUIDField(read_only=True)
    assignee_id = serializers.UUIDField(read_only=True, allow_null=True)
    evidence = EvidenceSerializer(many=True)
    request_ids = serializers.SerializerMethodField(help_text="Of the latest occurrences.")

    class Meta:
        model = SecurityIncident
        fields = [
            "id",
            "project_id",
            "category",
            "severity",
            "status",
            "first_seen_at",
            "last_seen_at",
            "occurrences",
            "decision",
            "highest_risk",
            "evidence",
            "request_ids",
            "assignee_id",
            "notes",
            "closed_at",
        ]

    def get_request_ids(self, incident: SecurityIncident) -> list[str]:
        latest = incident.occurrence_list.select_related("scan")[:20]
        return [occurrence.scan.request_id for occurrence in latest]


class IncidentChangeSerializer(serializers.Serializer[dict[str, Any]]):
    status = serializers.ChoiceField(choices=IncidentStatus.choices, required=False)
    assignee_id = serializers.UUIDField(
        required=False, allow_null=True, help_text="A member of the organization."
    )
    notes = serializers.CharField(required=False, allow_blank=True, max_length=5000)


class IncidentPagination(CursorPagination):
    page_size = 50
    ordering = ("-created_at", "-pk")


def _incidents(request: Request) -> QuerySet[SecurityIncident]:
    return SecurityIncident.objects.filter(project=cast(APIKey, request.auth).project)


class IncidentListAPI(ListAPIView[SecurityIncident]):
    required_scopes = (Scope.INCIDENTS_READ,)
    serializer_class = IncidentSerializer
    pagination_class = IncidentPagination

    @extend_schema(
        summary="List incidents",
        description="Incidents of the key's project, newest first.",
        tags=["Incidents"],
        parameters=[OpenApiParameter("status", str, enum=IncidentStatus.values)],
    )
    def get(self, *args: Any, **kwargs: Any) -> Any:
        return super().get(*args, **kwargs)

    def get_queryset(self) -> QuerySet[SecurityIncident]:
        if getattr(self, "swagger_fake_view", False):
            return SecurityIncident.objects.none()
        incidents = _incidents(self.request)
        if status := self.request.query_params.get("status"):
            incidents = incidents.filter(status=status)
        return incidents


class IncidentDetailAPI(APIView):
    @property
    def required_scopes(self) -> tuple[Scope, ...]:
        writing = self.request.method == "PATCH"
        return (Scope.INCIDENTS_WRITE,) if writing else (Scope.INCIDENTS_READ,)

    @extend_schema(
        summary="Read an incident",
        tags=["Incidents"],
        responses={200: IncidentSerializer, **ERRORS},
    )
    def get(self, request: Request, incident_id: UUID) -> Response:
        incident = get_object_or_404(_incidents(request), pk=incident_id)
        return Response(IncidentSerializer(incident).data)

    @extend_schema(
        summary="Change an incident",
        description="A status of FALSE_POSITIVE is a note for people. It changes no rule.",
        tags=["Incidents"],
        request=IncidentChangeSerializer,
        responses={200: IncidentSerializer, **ERRORS},
    )
    def patch(self, request: Request, incident_id: UUID) -> Response:
        api_key = cast(APIKey, request.auth)
        incident = get_object_or_404(_incidents(request), pk=incident_id)
        serializer = IncidentChangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        if data.get("assignee_id"):
            members = OrganizationMembership.objects.filter(
                organization=api_key.project.organization, user_id=data["assignee_id"]
            )
            if not members.exists():
                raise serializers.ValidationError({"assignee_id": ["Not a member."]})
        try:
            changed = services.update(
                incident,
                status=IncidentStatus(data.get("status", incident.status)),
                assignee_id=data.get("assignee_id", incident.assignee_id),
                notes=data.get("notes", incident.notes),
                acting_key_id=api_key.pk,
            )
        except IntegrityError:
            raise serializers.ValidationError(
                {"status": ["A newer incident of this kind is still open."]}
            ) from None
        return Response(IncidentSerializer(changed).data)
