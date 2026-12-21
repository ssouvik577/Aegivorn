from django.urls import path

from apps.audit import api

app_name = "audit_api"

urlpatterns = [
    path("logs/", api.ScanLogView.as_view(), name="logs"),
    path("changes/", api.ChangeLogView.as_view(), name="changes"),
]
