from django.urls import path

from apps.policies import views

app_name = "policies"

# "-" cannot start a policy name, so these never collide with one.
urlpatterns = [
    path("", views.PolicyListView.as_view(), name="list"),
    path("-/new/", views.PolicyCreateView.as_view(), name="create"),
    path("-/import/", views.PolicyImportView.as_view(), name="import"),
    path("<slug:policy_name>/", views.PolicyDetailView.as_view(), name="detail"),
    path("<slug:policy_name>/edit/", views.PolicyEditView.as_view(), name="edit"),
    path("<slug:policy_name>/rollback/", views.PolicyRollbackView.as_view(), name="rollback"),
    path(
        "<slug:policy_name>/v<int:number>/activate/",
        views.PolicyActivateView.as_view(),
        name="activate",
    ),
    path(
        "<slug:policy_name>/v<int:number>/export/", views.PolicyExportView.as_view(), name="export"
    ),
]
