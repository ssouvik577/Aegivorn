from django.urls import path

from apps.gateway import views

app_name = "gateway"

urlpatterns = [
    path("input/", views.InputScanView.as_view(), name="scan_input"),
    path("output/", views.OutputScanView.as_view(), name="scan_output"),
    path("context/", views.ContextScanView.as_view(), name="scan_context"),
    path("tools/", views.ToolScanView.as_view(), name="scan_tools"),
    path("batch/", views.BatchScanView.as_view(), name="scan_batch"),
]
