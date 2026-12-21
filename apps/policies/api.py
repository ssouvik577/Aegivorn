"""Policy API. Keys need ``policies:read`` or ``policies:write``."""

from __future__ import annotations

from typing import Any, cast

from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import serializers, status
from rest_framework.exceptions import APIException, ValidationError
from rest_framework.generics import ListAPIView
from rest_framework.pagination import PageNumberPagination
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from aegivorn_engine import ScanType
from aegivorn_engine.core.exceptions import InputValidationError, PipelineStageError
from aegivorn_engine.policies.schema import PolicyDocument, PolicyError, policy_from_data
from apps.api_keys.models import APIKey, Scope
from apps.core.api import ErrorSerializer
from apps.core.exceptions import ContentTooLarge, ServiceUnavailable
from apps.gateway import engine
from apps.gateway.serializers import ScanResponseSerializer, result_to_data
from apps.policies import services
from apps.policies.models import PolicyVersion, SecurityPolicy

Data = dict[str, Any]
ERRORS = dict.fromkeys((400, 401, 403, 404, 409, 429), ErrorSerializer)


class Conflict(APIException):
    status_code = status.HTTP_409_CONFLICT
    default_code = "conflict"


class Pagination(PageNumberPagination):
    page_size = 50


class StoredPolicySerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    name = serializers.CharField()
    active_version = serializers.IntegerField(source="active_version.number", allow_null=True)
    document = serializers.DictField(
        source="active_version.content", help_text="Settings of the active version."
    )
    updated_at = serializers.DateTimeField()


class VersionSerializer(serializers.Serializer[Any]):
    number = serializers.IntegerField()
    note = serializers.CharField()
    created_at = serializers.DateTimeField()


class PolicyDetailSerializer(StoredPolicySerializer):
    versions = VersionSerializer(many=True)


class PolicyDocumentSerializer(serializers.Serializer[Data]):
    document = serializers.DictField(help_text="A complete policy document.")
    note = serializers.CharField(max_length=200, required=False, default="", allow_blank=True)


class NumberSerializer(serializers.Serializer[Data]):
    version = serializers.IntegerField(min_value=1)


class DryRunSerializer(serializers.Serializer[Data]):
    content = serializers.CharField(trim_whitespace=False, allow_blank=True, max_length=20_000)
    scan_type = serializers.ChoiceField(
        choices=[t.value for t in ScanType if t not in (ScanType.DOCUMENT, ScanType.TOOL_CALL)],
        default=ScanType.USER_INPUT.value,
    )
    version = serializers.IntegerField(
        min_value=1, required=False, help_text="Defaults to the active version."
    )


def _document(data: object) -> PolicyDocument:
    try:
        return policy_from_data(data)
    except PolicyError as exc:
        raise ValidationError({"document": [str(exc)]}) from None


class PolicyAPIView(APIView):
    read_scopes: tuple[Scope, ...] = (Scope.POLICIES_READ,)
    write_scopes: tuple[Scope, ...] = (Scope.POLICIES_WRITE,)

    @property
    def required_scopes(self) -> tuple[Scope, ...]:
        return self.read_scopes if self.request.method in ("GET", "HEAD") else self.write_scopes

    @property
    def api_key(self) -> APIKey:
        return cast(APIKey, self.request.auth)

    def queryset_for_key(self) -> Any:
        return (
            SecurityPolicy.objects.for_organization(self.api_key.project.organization)
            .select_related("active_version")
            .order_by("name")
        )

    def get_policy(self) -> SecurityPolicy:
        policy: SecurityPolicy = get_object_or_404(
            self.queryset_for_key(), pk=self.kwargs["policy_id"]
        )
        return policy

    def get_version(self, policy: SecurityPolicy, number: int) -> PolicyVersion:
        return get_object_or_404(policy.versions.select_related("policy"), number=number)

    def validated(self, serializer: type[serializers.Serializer[Any]]) -> Data:
        bound = serializer(data=self.request.data)
        bound.is_valid(raise_exception=True)
        return cast("Data", bound.validated_data)

    def detail(self, policy: SecurityPolicy, *, status_code: int = 200) -> Response:
        policy = self.queryset_for_key().get(pk=policy.pk)
        return Response(PolicyDetailSerializer(policy).data, status=status_code)


@extend_schema_view(
    get=extend_schema(summary="List policies", tags=["Policies"], responses=StoredPolicySerializer)
)
class PolicyListView(PolicyAPIView, ListAPIView[SecurityPolicy]):
    serializer_class = StoredPolicySerializer
    pagination_class = Pagination

    def get_queryset(self) -> Any:
        if getattr(self, "swagger_fake_view", False):
            return SecurityPolicy.objects.none()
        return self.queryset_for_key()

    @extend_schema(
        summary="Create a policy",
        description="Its first version is active. Projects use it once it is assigned to them.",
        tags=["Policies"],
        request=PolicyDocumentSerializer,
        responses={201: PolicyDetailSerializer, **ERRORS},
    )
    def post(self, request: Request) -> Response:
        data = self.validated(PolicyDocumentSerializer)
        try:
            policy = services.create_policy(
                organization=self.api_key.project.organization,
                document=_document(data["document"]),
                actor_id=None,
                note=data["note"],
                acting_key_id=self.api_key.pk,
            )
        except services.PolicyChangeError as exc:
            raise Conflict(str(exc)) from None
        return self.detail(policy, status_code=201)


class PolicyDetailView(PolicyAPIView):
    @extend_schema(
        summary="Get a policy", tags=["Policies"], responses={200: PolicyDetailSerializer, **ERRORS}
    )
    def get(self, request: Request, policy_id: str) -> Response:
        return self.detail(self.get_policy())

    @extend_schema(
        summary="Add a version",
        description="Stores the document as a new version, which has no effect until activated.",
        tags=["Policies"],
        request=PolicyDocumentSerializer,
        responses={200: PolicyDetailSerializer, **ERRORS},
    )
    def patch(self, request: Request, policy_id: str) -> Response:
        policy = self.get_policy()
        data = self.validated(PolicyDocumentSerializer)
        services.add_version(
            policy=policy,
            document=_document(data["document"]),
            actor_id=None,
            note=data["note"],
            acting_key_id=self.api_key.pk,
        )
        return self.detail(policy)


class PolicyActivateView(PolicyAPIView):
    @extend_schema(
        summary="Activate a version",
        tags=["Policies"],
        request=NumberSerializer,
        responses={200: PolicyDetailSerializer, **ERRORS},
    )
    def post(self, request: Request, policy_id: str) -> Response:
        policy = self.get_policy()
        version = self.get_version(policy, self.validated(NumberSerializer)["version"])
        try:
            services.activate(
                policy=policy, version=version, actor_id=None, acting_key_id=self.api_key.pk
            )
        except services.PolicyChangeError as exc:
            raise Conflict(str(exc)) from None
        return self.detail(policy)


class PolicyRollbackView(PolicyAPIView):
    @extend_schema(
        summary="Roll back to the previous version",
        tags=["Policies"],
        request=None,
        responses={200: PolicyDetailSerializer, **ERRORS},
    )
    def post(self, request: Request, policy_id: str) -> Response:
        policy = self.get_policy()
        try:
            services.rollback(policy=policy, actor_id=None, acting_key_id=self.api_key.pk)
        except services.PolicyChangeError as exc:
            raise Conflict(str(exc)) from None
        return self.detail(policy)


class PolicyTestView(PolicyAPIView):
    """Changes nothing, so reading rights are enough."""

    write_scopes = (Scope.POLICIES_READ,)

    @extend_schema(
        summary="Try a policy",
        description="Scans a text under any version. The result is not recorded.",
        tags=["Policies"],
        request=DryRunSerializer,
        responses={200: ScanResponseSerializer, **ERRORS},
    )
    def post(self, request: Request, policy_id: str) -> Response:
        policy = self.get_policy()
        data = self.validated(DryRunSerializer)
        version = policy.active_version
        if "version" in data:
            version = self.get_version(policy, data["version"])
        if version is None:
            raise Conflict("The policy has no active version.")
        scan_type = ScanType(data["scan_type"])
        try:
            result = engine.scan(
                scan_type=scan_type,
                segments=[engine.segment(data["content"], scan_type)],
                organization_id=policy.organization_id,
                policy=services.evaluator_for(version),
            )
        except InputValidationError as exc:
            raise ContentTooLarge(str(exc)) from None
        except PolicyError as exc:
            raise Conflict(f"This version is not valid: {exc}") from None
        except PipelineStageError:
            raise ServiceUnavailable("The scan failed.", code="scan_failed") from None
        return Response(result_to_data(result))
