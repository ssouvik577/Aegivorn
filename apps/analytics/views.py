"""The analytics page and its API."""

from __future__ import annotations

from typing import Any, cast

from django.views.generic import TemplateView
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import serializers
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.analytics import queries
from apps.analytics.queries import DEFAULT_PERIOD, PERIODS, Selection
from apps.api_keys.models import APIKey, Scope
from apps.core.api import ErrorSerializer
from apps.core.htmx import PartialListMixin
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.models import Organization
from apps.organizations.permissions import Permission
from apps.projects.models import Project

Data = dict[str, Any]


def select(organization: Organization, parameters: Any) -> Selection:
    """Unknown values fall back to the defaults, as on the other pages."""
    days = parameters.get("days", DEFAULT_PERIOD)
    return Selection(
        organization=organization,
        days=int(days if days in PERIODS else DEFAULT_PERIOD),
        project=Project.objects.for_organization(organization)
        .filter(slug=parameters.get("project", ""))
        .first(),
    )


class AnalyticsView(OrganizationAccessMixin, PartialListMixin, TemplateView):
    template_name = "analytics/page.html"
    list_template_name = "analytics/figures.html"
    list_id = "figures"
    required_permission = Permission.EVENT_VIEW

    def get_context_data(self, **kwargs: Any) -> Data:
        selection = select(self.organization, self.request.GET)
        overview = queries.overview(selection)
        threats = queries.threats(selection)
        latency = queries.latency(selection)
        return super().get_context_data(**kwargs) | {
            "selection": selection,
            "days": str(selection.days),
            "periods": PERIODS,
            "projects": Project.objects.for_organization(self.organization),
            "overview": overview,
            "threats": threats,
            "latency": latency,
            "chart_data": {
                "hourly": selection.hourly,
                "decisions": overview["series"],
                "threats": threats["categories"],
                "latency": latency["series"],
            },
        }


class TotalsSerializer(serializers.Serializer[Data]):
    total = serializers.IntegerField()
    passed = serializers.IntegerField(help_text="Allowed or flagged.")
    masked = serializers.IntegerField()
    stopped = serializers.IntegerField(help_text="Blocked, quarantined or held for approval.")
    critical = serializers.IntegerField(help_text="With critical risk.")
    incomplete = serializers.IntegerField(help_text="With a detector that did not finish.")


class DecisionStepSerializer(serializers.Serializer[Data]):
    time = serializers.DateTimeField()
    passed = serializers.IntegerField()
    masked = serializers.IntegerField()
    stopped = serializers.IntegerField()


class OverviewSerializer(serializers.Serializer[Data]):
    totals = TotalsSerializer()
    series = DecisionStepSerializer(many=True)


class ThreatCategoryCountSerializer(serializers.Serializer[Data]):
    category = serializers.CharField()
    scans = serializers.IntegerField()


class ThreatTypeCountSerializer(ThreatCategoryCountSerializer):
    type = serializers.CharField()


class ThreatsSerializer(serializers.Serializer[Data]):
    categories = ThreatCategoryCountSerializer(many=True)
    types = ThreatTypeCountSerializer(many=True, help_text="The ten most frequent.")


class LatencyTotalsSerializer(serializers.Serializer[Data]):
    scans = serializers.IntegerField()
    average = serializers.FloatField(allow_null=True)
    p50 = serializers.FloatField(allow_null=True)
    p95 = serializers.FloatField(allow_null=True)


class LatencyStepSerializer(serializers.Serializer[Data]):
    time = serializers.DateTimeField()
    p50 = serializers.FloatField(allow_null=True)
    p95 = serializers.FloatField(allow_null=True)


class ProviderLatencySerializer(serializers.Serializer[Data]):
    provider = serializers.CharField()
    model = serializers.CharField()
    calls = serializers.IntegerField()
    failed = serializers.IntegerField()
    p50 = serializers.FloatField()
    p95 = serializers.FloatField()


class LatencySerializer(serializers.Serializer[Data]):
    totals = LatencyTotalsSerializer()
    series = LatencyStepSerializer(many=True)
    providers = ProviderLatencySerializer(many=True)


_PARAMETERS = [
    OpenApiParameter("days", str, enum=list(PERIODS), default=DEFAULT_PERIOD),
    OpenApiParameter("project", str, description="Slug of one project. Otherwise all."),
]
_ERRORS = dict.fromkeys((400, 401, 403, 429, 503), ErrorSerializer)


class AnalyticsAPI(APIView):
    required_scopes = (Scope.AUDIT_READ,)

    def selection(self, request: Request) -> Selection:
        """Unlike the page, refuses unknown values: wrong figures would go unnoticed."""
        organization = cast(APIKey, request.auth).project.organization
        given = request.query_params
        if given.get("days", DEFAULT_PERIOD) not in PERIODS:
            raise serializers.ValidationError({"days": [f"Use one of {', '.join(PERIODS)}."]})
        selection = select(organization, given)
        if given.get("project") and selection.project is None:
            raise serializers.ValidationError({"project": ["There is no such project."]})
        return selection


class OverviewAPI(AnalyticsAPI):
    @extend_schema(
        summary="Decisions over time",
        tags=["Analytics"],
        parameters=_PARAMETERS,
        responses={200: OverviewSerializer, **_ERRORS},
    )
    def get(self, request: Request) -> Response:
        return Response(OverviewSerializer(queries.overview(self.selection(request))).data)


class ThreatsAPI(AnalyticsAPI):
    @extend_schema(
        summary="Scans by kind of threat",
        tags=["Analytics"],
        parameters=_PARAMETERS,
        responses={200: ThreatsSerializer, **_ERRORS},
    )
    def get(self, request: Request) -> Response:
        return Response(ThreatsSerializer(queries.threats(self.selection(request))).data)


class LatencyAPI(AnalyticsAPI):
    @extend_schema(
        summary="Duration of scans and provider calls",
        description="Milliseconds. Scans of files are left out, because they take far longer.",
        tags=["Analytics"],
        parameters=_PARAMETERS,
        responses={200: LatencySerializer, **_ERRORS},
    )
    def get(self, request: Request) -> Response:
        return Response(LatencySerializer(queries.latency(self.selection(request))).data)
