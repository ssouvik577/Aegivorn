from django.urls import path

from apps.rules import views

app_name = "rules"

urlpatterns = [
    path("", views.RuleListView.as_view(), name="list"),
    path("new/", views.RuleCreateView.as_view(), name="create"),
    path("<uuid:rule_id>/edit/", views.RuleEditView.as_view(), name="edit"),
    path("<uuid:rule_id>/delete/", views.RuleDeleteView.as_view(), name="delete"),
    path("protected/new/", views.ProtectView.as_view(), name="protect"),
    path("protected/<uuid:content_id>/delete/", views.UnprotectView.as_view(), name="unprotect"),
]
