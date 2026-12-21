"""The error envelope shared by every API endpoint."""

from __future__ import annotations

from typing import Any

from django.core.exceptions import PermissionDenied, RequestDataTooBig
from django.http import Http404
from rest_framework import exceptions, serializers
from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_exception_handler

from apps.core.exceptions import ContentTooLarge
from apps.core.log_format import request_id_var


class ErrorDetailSerializer(serializers.Serializer[dict[str, Any]]):
    code = serializers.CharField()
    message = serializers.CharField()
    fields = serializers.DictField(  # type: ignore[assignment]
        required=False, help_text="Validation errors by field name."
    )


class ErrorSerializer(serializers.Serializer[dict[str, Any]]):
    request_id = serializers.CharField()
    error = ErrorDetailSerializer()


def exception_handler(exc: Exception, context: dict[str, Any]) -> Response | None:
    """Render handled errors as ``{"request_id": ..., "error": {...}}``.

    Returning None lets Django produce its generic 500, which hides the cause.
    """
    if isinstance(exc, RequestDataTooBig):
        exc = ContentTooLarge()
    response = drf_exception_handler(exc, context)
    if response is None:
        return None
    if isinstance(exc, Http404):
        exc = exceptions.NotFound()
    elif isinstance(exc, PermissionDenied):
        exc = exceptions.PermissionDenied()

    error: dict[str, Any]
    if isinstance(exc, exceptions.ValidationError):
        error = {"code": "validation_error", "message": "The request is invalid."}
        error["fields"] = exc.detail if isinstance(exc.detail, dict) else {"detail": exc.detail}
    elif isinstance(exc, exceptions.APIException):
        codes = exc.get_codes()
        error = {
            "code": codes if isinstance(codes, str) else exc.default_code,
            "message": str(exc.detail),
        }
    else:
        error = {"code": "error", "message": "The request could not be processed."}
    response.data = {"request_id": request_id_var.get(), "error": error}
    return response
