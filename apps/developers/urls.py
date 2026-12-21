from django.urls import path

from apps.developers import views

app_name = "developers"

urlpatterns = [
    path("", views.StartView.as_view(), name="start"),
    path("reference/", views.ReferenceView.as_view(), name="reference"),
    path("sdk/", views.SDKView.as_view(), name="sdk"),
]
