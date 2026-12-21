"""Adds to the API description what the reference shows besides the formats."""

from __future__ import annotations

from typing import Any

from drf_spectacular.openapi import AutoSchema


class ScopedAutoSchema(AutoSchema):
    """Writes down which scopes of a key an endpoint needs."""

    def get_operation(self, *args: Any, **kwargs: Any) -> dict[str, Any] | None:
        operation: dict[str, Any] | None = super().get_operation(*args, **kwargs)
        if operation is not None:
            operation["x-scopes"] = [
                str(scope) for scope in getattr(self.view, "required_scopes", ())
            ]
        return operation
