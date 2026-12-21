"""Document API."""

from __future__ import annotations

from typing import Any, cast

from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import serializers, status
from rest_framework.exceptions import APIException, ValidationError
from rest_framework.generics import ListAPIView
from rest_framework.pagination import PageNumberPagination
from rest_framework.parsers import MultiPartParser
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from aegivorn_engine.policies.schema import PolicyError
from apps.api_keys.models import APIKey, Scope
from apps.core.api import ErrorSerializer
from apps.core.exceptions import ContentTooLarge, ServiceUnavailable
from apps.documents import services
from apps.documents.models import Document, DocumentStatus
from apps.documents.reports import full_report

ERRORS = dict.fromkeys((400, 401, 403, 404, 409, 413, 429, 503), ErrorSerializer)


class Conflict(APIException):
    status_code = status.HTTP_409_CONFLICT
    default_code = "conflict"


class TooManyWaiting(APIException):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    default_code = "too_many_waiting"


class UploadSerializer(serializers.Serializer[Any]):
    file = serializers.FileField(allow_empty_file=True)


class StatusSerializer(serializers.Serializer[Document]):
    id = serializers.UUIDField()
    status = serializers.ChoiceField(choices=DocumentStatus.choices)


class DocumentSerializer(StatusSerializer):
    filename = serializers.CharField()
    file_type = serializers.CharField()
    size = serializers.IntegerField()
    sha256 = serializers.CharField()
    created_at = serializers.DateTimeField()
    file_expires_at = serializers.DateTimeField()
    file_deleted_at = serializers.DateTimeField(allow_null=True)


class Pagination(PageNumberPagination):
    page_size = 50


class DocumentAPIView(APIView):
    """A key sees the documents of its own project only."""

    @property
    def required_scopes(self) -> tuple[Scope, ...]:
        reading = self.request.method in ("GET", "HEAD")
        return (Scope.DOCUMENTS_READ if reading else Scope.DOCUMENTS_WRITE,)

    def documents(self) -> Any:
        return Document.objects.filter(project=cast(APIKey, self.request.auth).project_id)

    def get_document(self) -> Document:
        document: Document = get_object_or_404(
            self.documents().select_related("project__organization"), pk=self.kwargs["document_id"]
        )
        return document


class UploadView(DocumentAPIView):
    parser_classes = (MultiPartParser,)

    @extend_schema(
        summary="Upload a document",
        description=(
            "The scan runs in the background. Ask for the status until it is neither QUEUED nor "
            "SCANNING, and use the document only if it is APPROVED."
        ),
        tags=["Documents"],
        request={"multipart/form-data": UploadSerializer},
        responses={202: DocumentSerializer, **ERRORS},
    )
    def post(self, request: Request) -> Response:
        serializer = UploadSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        upload = serializer.validated_data["file"]
        api_key = cast(APIKey, request.auth)
        try:
            document = services.receive(
                project=api_key.project,
                filename=upload.name or "",
                data=upload.read(),
                api_key=api_key,
            )
        except services.TooLargeError as exc:
            raise ContentTooLarge(str(exc)) from None
        except services.TooManyError as exc:
            raise TooManyWaiting(str(exc)) from None
        except services.DocumentError as exc:
            raise ValidationError({"file": [str(exc)]}) from None
        except PolicyError:
            raise ServiceUnavailable("The project's policy is not usable.") from None
        return Response(DocumentSerializer(document).data, status=status.HTTP_202_ACCEPTED)


@extend_schema(summary="List documents", tags=["Documents"], responses=DocumentSerializer)
class DocumentListView(DocumentAPIView, ListAPIView[Document]):
    serializer_class = DocumentSerializer
    pagination_class = Pagination

    def get_queryset(self) -> Any:
        if getattr(self, "swagger_fake_view", False):
            return Document.objects.none()
        return self.documents()


class DocumentDetailView(DocumentAPIView):
    @extend_schema(
        summary="Get a document",
        tags=["Documents"],
        responses={200: DocumentSerializer, **ERRORS},
    )
    def get(self, request: Request, document_id: str) -> Response:
        return Response(DocumentSerializer(self.get_document()).data)

    @extend_schema(
        summary="Delete a document",
        description="Deletes the file and its reports. Scan records stay for their retention time.",
        tags=["Documents"],
        responses={204: OpenApiResponse(description="Deleted"), **ERRORS},
    )
    def delete(self, request: Request, document_id: str) -> HttpResponse:
        services.remove(self.get_document())
        return Response(status=status.HTTP_204_NO_CONTENT)


class DocumentStatusView(DocumentAPIView):
    @extend_schema(
        summary="Get the status", tags=["Documents"], responses={200: StatusSerializer, **ERRORS}
    )
    def get(self, request: Request, document_id: str) -> Response:
        return Response(StatusSerializer(self.get_document()).data)


class DocumentReportView(DocumentAPIView):
    @extend_schema(
        summary="Get the report of the latest scan",
        description="Lists findings with their location. It never includes the document's text.",
        tags=["Documents"],
        responses={200: OpenApiResponse(response=dict, description="Report"), **ERRORS},
    )
    def get(self, request: Request, document_id: str) -> Response:
        document = self.get_document()
        if document.is_waiting:
            raise Conflict("The scan has not finished yet.")
        return Response(full_report(document))


class DocumentRescanView(DocumentAPIView):
    @extend_schema(
        summary="Scan again",
        description="For example after the policy or the detection rules changed.",
        tags=["Documents"],
        request=None,
        responses={202: StatusSerializer, **ERRORS},
    )
    def post(self, request: Request, document_id: str) -> Response:
        document = self.get_document()
        try:
            services.request_scan(document)
        except services.DocumentError as exc:
            raise Conflict(str(exc)) from None
        return Response(StatusSerializer(document).data, status=status.HTTP_202_ACCEPTED)
