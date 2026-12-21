from django.urls import path

from apps.policies import api

app_name = "policies_api"

urlpatterns = [
    path("", api.PolicyListView.as_view(), name="list"),
    path("<uuid:policy_id>/", api.PolicyDetailView.as_view(), name="detail"),
    path("<uuid:policy_id>/activate/", api.PolicyActivateView.as_view(), name="activate"),
    path("<uuid:policy_id>/rollback/", api.PolicyRollbackView.as_view(), name="rollback"),
    path("<uuid:policy_id>/test/", api.PolicyTestView.as_view(), name="test"),
]
