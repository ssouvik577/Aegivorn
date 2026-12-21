from django.urls import path

from apps.projects import views

app_name = "projects"

urlpatterns = [
    path("", views.ProjectListView.as_view(), name="list"),
    path("new/", views.ProjectCreateView.as_view(), name="create"),
    path("<slug:project_slug>/", views.ProjectDetailView.as_view(), name="detail"),
    path(
        "<slug:project_slug>/security/",
        views.ProjectSecurityView.as_view(),
        name="security",
    ),
    path("<slug:project_slug>/delete/", views.ProjectDeleteView.as_view(), name="delete"),
    path("<slug:project_slug>/edit/", views.ProjectUpdateView.as_view(), name="edit"),
]
