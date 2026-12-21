"""View mixins that serve HTMX fragments and full pages from the same view."""

from __future__ import annotations

from typing import Any, ClassVar

from django.http import HttpRequest, HttpResponse


class PartialListMixin:
    """Returns only the list when HTMX asks to replace it."""

    request: HttpRequest
    list_id: ClassVar[str]
    list_template_name: ClassVar[str]

    def get_template_names(self) -> list[str]:
        htmx = getattr(self.request, "htmx", None)
        if htmx and htmx.target == self.list_id:
            return [self.list_template_name]
        return super().get_template_names()  # type: ignore[misc, no-any-return]

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context: dict[str, Any] = super().get_context_data(**kwargs)  # type: ignore[misc]
        context["list_id"] = self.list_id
        context["list_template"] = self.list_template_name
        return context


class ModalFormMixin:
    """A form shown in a dialog with HTMX, and on its own page without it."""

    request: HttpRequest
    title: ClassVar[str]
    submit_label: ClassVar[str] = "Save"
    description: ClassVar[str] = ""
    destructive: ClassVar[bool] = False

    def get_template_names(self) -> list[str]:
        if getattr(self.request, "htmx", None):
            return ["components/form_modal.html"]
        return ["components/form_page.html"]

    def get_cancel_url(self) -> str:
        raise NotImplementedError

    def get_description(self) -> str:
        return self.description

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context: dict[str, Any] = super().get_context_data(**kwargs)  # type: ignore[misc]
        # Values passed in by the view win over the form's defaults.
        return {
            "title": self.title,
            "submit_label": self.submit_label,
            "description": self.get_description(),
            "destructive": self.destructive,
            "cancel_url": self.get_cancel_url(),
        } | context

    def form_invalid(self, form: Any) -> HttpResponse:
        response: HttpResponse = super().form_invalid(form)  # type: ignore[misc]
        response.status_code = 422
        return response
