from django.urls import path

from apps.audit import views

app_name = "audit"

urlpatterns = [
    path("events/", views.EventListView.as_view(), name="events"),
    path("events/<uuid:record_id>/", views.EventDetailView.as_view(), name="event"),
    path("audit/", views.AuditLogView.as_view(), name="log"),
]
