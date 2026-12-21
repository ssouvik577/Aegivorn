"""API exceptions. Kept free of ``rest_framework.views``, which imports this indirectly."""

from rest_framework import status
from rest_framework.exceptions import APIException


class ContentTooLarge(APIException):
    status_code = status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
    default_detail = "The content is larger than allowed."
    default_code = "content_too_large"


class ServiceUnavailable(APIException):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    default_detail = "A required service is temporarily unavailable."
    default_code = "service_unavailable"
