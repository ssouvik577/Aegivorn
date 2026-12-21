from django.contrib import admin
from django.contrib.auth.decorators import login_not_required
from django.templatetags.static import static
from django.urls import include, path
from django.views.generic import RedirectView
from drf_spectacular.views import SpectacularAPIView

from apps.accounts.views import admin_login
from apps.analytics.views import AnalyticsView
from apps.api_keys.views import WhoAmIView
from apps.core import views as core_views
from apps.dashboard.views import AboutView, OwnerView
from apps.developers.views import docs_redirect
from apps.gateway.playground import PlaygroundView
from apps.gateway.views import ChatCompletionView, metrics_view

admin.site.site_header = "Aegivorn administration"
admin.site.site_title = "Aegivorn"
admin.site.index_title = "Administration"
admin.site.login = login_not_required(admin_login)  # type: ignore[method-assign, assignment]

# For pages that do not name their icon, such as the admin.
favicon_view = login_not_required(RedirectView.as_view(url=static("images/favicon.svg")))

urlpatterns = [
    path("favicon.ico", favicon_view),
    path("health/live/", core_views.live, name="health_live"),
    path("health/ready/", core_views.ready, name="health_ready"),
    path("admin/", admin.site.urls),
    path("accounts/", include("apps.accounts.urls")),
    path("api/schema/", SpectacularAPIView.as_view(), name="api_schema"),
    path("api/docs/", docs_redirect, name="api_docs"),
    path("v1/chat/completions", ChatCompletionView.as_view(), name="chat_completions"),
    path("metrics/", metrics_view, name="metrics"),
    path("api/v1/policies/", include("apps.policies.api_urls")),
    path("api/v1/audit/", include("apps.audit.api_urls")),
    path("api/v1/incidents/", include("apps.incidents.api_urls")),
    path("api/v1/analytics/", include("apps.analytics.api_urls")),
    path("api/v1/documents/", include("apps.documents.api_urls")),
    path("api/v1/scan/", include("apps.gateway.urls")),
    path("api/v1/whoami/", WhoAmIView.as_view(), name="api_whoami"),
    path("orgs/<slug:org_slug>/projects/", include("apps.projects.urls")),
    path("orgs/<slug:org_slug>/projects/<slug:project_slug>/keys/", include("apps.api_keys.urls")),
    path("orgs/<slug:org_slug>/playground/", PlaygroundView.as_view(), name="playground"),
    path("orgs/<slug:org_slug>/about/", AboutView.as_view(), name="about"),
    path("orgs/<slug:org_slug>/owner/", OwnerView.as_view(), name="owner"),
    path("orgs/<slug:org_slug>/developers/", include("apps.developers.urls")),
    path("orgs/<slug:org_slug>/incidents/", include("apps.incidents.urls")),
    path("orgs/<slug:org_slug>/analytics/", AnalyticsView.as_view(), name="analytics"),
    path("orgs/<slug:org_slug>/rules/", include("apps.rules.urls")),
    path("orgs/<slug:org_slug>/documents/", include("apps.documents.urls")),
    path("orgs/<slug:org_slug>/policies/", include("apps.policies.urls")),
    path("orgs/<slug:org_slug>/", include("apps.audit.urls")),
    path(
        "orgs/<slug:org_slug>/projects/<slug:project_slug>/providers/",
        include("apps.providers.urls"),
    ),
    path(
        "orgs/<slug:org_slug>/projects/<slug:project_slug>/webhooks/",
        include("apps.webhooks.urls"),
    ),
    path("orgs/", include("apps.organizations.urls")),
    path("", include("apps.dashboard.urls")),
]
