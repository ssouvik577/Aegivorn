from django.urls import path

from apps.providers import views

app_name = "providers"

urlpatterns = [
    path("new/", views.ProviderCreateView.as_view(), name="create"),
    path("<uuid:provider_id>/edit/", views.ProviderEditView.as_view(), name="edit"),
    path("<uuid:provider_id>/delete/", views.ProviderDeleteView.as_view(), name="delete"),
]
