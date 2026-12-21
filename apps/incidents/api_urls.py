from django.urls import path

from apps.incidents import api

app_name = "incidents_api"

urlpatterns = [
    path("", api.IncidentListAPI.as_view(), name="list"),
    path("<uuid:incident_id>/", api.IncidentDetailAPI.as_view(), name="detail"),
]
