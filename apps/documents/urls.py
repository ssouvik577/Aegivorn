from django.urls import path

from apps.documents import views

app_name = "documents"

urlpatterns = [
    path("", views.DocumentListView.as_view(), name="list"),
    path("upload/", views.DocumentUploadView.as_view(), name="upload"),
    path("<uuid:document_id>/", views.DocumentDetailView.as_view(), name="detail"),
    path("<uuid:document_id>/report/", views.DocumentReportView.as_view(), name="report"),
    path("<uuid:document_id>/rescan/", views.DocumentRescanView.as_view(), name="rescan"),
    path("<uuid:document_id>/delete/", views.DocumentDeleteView.as_view(), name="delete"),
]
