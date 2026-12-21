from django.urls import path

from apps.analytics import views

app_name = "analytics_api"

urlpatterns = [
    path("overview/", views.OverviewAPI.as_view(), name="overview"),
    path("threats/", views.ThreatsAPI.as_view(), name="threats"),
    path("latency/", views.LatencyAPI.as_view(), name="latency"),
]
