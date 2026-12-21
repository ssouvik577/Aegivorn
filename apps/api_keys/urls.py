from django.urls import path

from apps.api_keys import views

app_name = "api_keys"

urlpatterns = [
    path("new/", views.KeyCreateView.as_view(), name="create"),
    path("<uuid:key_id>/rotate/", views.KeyRotateView.as_view(), name="rotate"),
    path("<uuid:key_id>/revoke/", views.KeyRevokeView.as_view(), name="revoke"),
]
