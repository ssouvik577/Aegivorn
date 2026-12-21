from django.urls import path

from apps.organizations import views

app_name = "organizations"

urlpatterns = [
    path("new/", views.OrganizationCreateView.as_view(), name="create"),
    path("<slug:org_slug>/settings/", views.OrganizationSettingsView.as_view(), name="settings"),
    path("<slug:org_slug>/members/", views.MemberListView.as_view(), name="members"),
    path("<slug:org_slug>/members/add/", views.MemberAddView.as_view(), name="member_add"),
    path(
        "<slug:org_slug>/members/<uuid:membership_id>/role/",
        views.MemberRoleView.as_view(),
        name="member_role",
    ),
    path(
        "<slug:org_slug>/members/<uuid:membership_id>/remove/",
        views.MemberRemoveView.as_view(),
        name="member_remove",
    ),
]
