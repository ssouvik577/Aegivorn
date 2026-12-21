from django.urls import path

from apps.dashboard.views import HomeView, OverviewView

app_name = "dashboard"

urlpatterns = [
    path("", HomeView.as_view(), name="home"),
    path("orgs/<slug:org_slug>/", OverviewView.as_view(), name="overview"),
]
