"""Document pages."""

from __future__ import annotations

from typing import Any

from django import forms
from django.conf import settings
from django.contrib import messages
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.generic import DetailView, FormView, ListView, View

from aegivorn_engine.policies.schema import PolicyError
from aegivorn_engine.scanners.file_types import EXTENSIONS
from apps.core import ratelimit
from apps.core.htmx import ModalFormMixin, PartialListMixin
from apps.documents import services
from apps.documents.models import Document, DocumentStatus
from apps.documents.reports import full_report
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.models import Organization
from apps.organizations.permissions import Permission
from apps.projects.models import Project


class DocumentAccessMixin(OrganizationAccessMixin):
    def find(self) -> Document:
        return get_object_or_404(
            Document.objects.for_organization(self.organization).select_related(
                "project__organization", "uploaded_by", "api_key"
            ),
            pk=self.kwargs["document_id"],  # type: ignore[attr-defined]
        )


class UploadForm(forms.Form):
    project = forms.ModelChoiceField(Project.objects.none(), empty_label=None)
    file = forms.FileField(
        allow_empty_file=True,
        widget=forms.ClearableFileInput(attrs={"accept": ",".join(sorted(EXTENSIONS))}),
        help_text="PDF, Word, Excel, text, Markdown, CSV, JSON or HTML.",
    )

    def __init__(self, *args: Any, organization: Organization, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        field = self.fields["project"]
        assert isinstance(field, forms.ModelChoiceField)  # noqa: S101  # nosec B101
        field.queryset = Project.objects.for_organization(organization).filter(is_active=True)


class DocumentListView(OrganizationAccessMixin, PartialListMixin, ListView[Document]):
    template_name = "documents/list.html"
    list_template_name = "documents/partials/table.html"
    list_id = "document-list"
    context_object_name = "documents"
    paginate_by = 25
    required_permission = Permission.DOCUMENT_VIEW

    def get_queryset(self) -> Any:
        documents = Document.objects.for_organization(self.organization).select_related(
            "project__organization"
        )
        if query := self.request.GET.get("q", "").strip():
            documents = documents.filter(filename__icontains=query)
        if (status := self.request.GET.get("status")) in DocumentStatus.values:
            documents = documents.filter(status=status)
        return documents

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        return context | {
            "statuses": DocumentStatus.choices,
            "malware_scanner": bool(settings.CLAMAV_HOST),
            # Ask again only while something on this page can still change.
            "poll": any(document.is_waiting for document in context["documents"]),
        }


class DocumentDetailView(DocumentAccessMixin, DetailView[Document]):
    template_name = "documents/detail.html"
    context_object_name = "document"
    required_permission = Permission.DOCUMENT_VIEW

    def get_template_names(self) -> list[str]:
        if getattr(self.request, "htmx", None):
            return ["documents/partials/report.html"]
        return [self.template_name]

    def get_object(self, queryset: Any = None) -> Document:
        return self.find()

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        return super().get_context_data(**kwargs) | {
            "scan": self.object.latest_scan,
            "scans": self.object.scans.all()[:20],
        }


class DocumentReportView(DocumentAccessMixin, View):
    required_permission = Permission.DOCUMENT_VIEW

    def get(self, request: HttpRequest, **kwargs: Any) -> HttpResponse:
        document = self.find()
        response = JsonResponse(full_report(document), json_dumps_params={"indent": 2})
        response["Content-Disposition"] = f'attachment; filename="report-{document.pk}.json"'
        return response


class DocumentUploadView(OrganizationAccessMixin, ModalFormMixin, FormView[UploadForm]):
    form_class = UploadForm
    required_permission = Permission.DOCUMENT_MANAGE
    title = "Upload document"
    submit_label = "Upload and scan"
    description = "The file is stored encrypted and deleted after the time set in the policy."

    def get_form_kwargs(self) -> dict[str, Any]:
        return super().get_form_kwargs() | {"organization": self.organization}

    def get_cancel_url(self) -> str:
        return reverse("documents:list", args=[self.organization.slug])

    def form_valid(self, form: UploadForm) -> HttpResponse:
        upload, user = form.cleaned_data["file"], self.request.user
        limit, window = settings.UPLOAD_LIMIT_PER_USER
        try:
            if not ratelimit.hit(
                "upload", str(user.pk), limit=limit, window_seconds=window
            ).allowed:
                form.add_error(None, "Too many uploads. Wait a minute and try again.")
                return self.form_invalid(form)
            document = services.receive(
                project=form.cleaned_data["project"],
                filename=upload.name or "",
                data=upload.read(),
                user_id=user.pk,
            )
        except services.DocumentError as exc:
            form.add_error("file", str(exc))
            return self.form_invalid(form)
        except (PolicyError, ratelimit.RateLimiterUnavailableError):
            form.add_error(None, "Uploading is not possible at the moment.")
            return self.form_invalid(form)
        return redirect(document)


class DocumentActionView(DocumentAccessMixin, ModalFormMixin, FormView[forms.Form]):
    form_class = forms.Form
    required_permission = Permission.DOCUMENT_MANAGE

    def get_cancel_url(self) -> str:
        return self.find().get_absolute_url()

    def get_description(self) -> str:
        return f"{self.find().filename}. {self.description}"


class DocumentRescanView(DocumentActionView):
    title = "Scan again"
    submit_label = "Scan again"
    description = "Uses the project's current policy and the current rules."

    def form_valid(self, form: forms.Form) -> HttpResponse:
        document = self.find()
        try:
            services.request_scan(document)
        except services.DocumentError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        return redirect(document)


class DocumentDeleteView(DocumentActionView):
    title = "Delete document"
    submit_label = "Delete document"
    destructive = True
    description = "The file and its reports are deleted. Security events about it stay."

    def form_valid(self, form: forms.Form) -> HttpResponse:
        services.remove(self.find(), user_id=self.request.user.pk)
        messages.success(self.request, "Document deleted.")
        return redirect("documents:list", self.organization.slug)
