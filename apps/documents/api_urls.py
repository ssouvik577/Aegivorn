from django.urls import path

from apps.documents import api

app_name = "documents_api"

urlpatterns = [
    path("", api.DocumentListView.as_view(), name="list"),
    path("upload/", api.UploadView.as_view(), name="upload"),
    path("<uuid:document_id>/", api.DocumentDetailView.as_view(), name="detail"),
    path("<uuid:document_id>/status/", api.DocumentStatusView.as_view(), name="status"),
    path("<uuid:document_id>/report/", api.DocumentReportView.as_view(), name="report"),
    path("<uuid:document_id>/rescan/", api.DocumentRescanView.as_view(), name="rescan"),
]
