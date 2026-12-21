"""Landing page and organization overview."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, cast

from django.conf import settings
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.postgres.aggregates import ArrayAgg
from django.db.models import Avg, Count, Q
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import timezone
from django.views.generic import ListView, TemplateView

from aegivorn_engine import Decision
from apps.accounts.models import User
from apps.analytics.queries import MASKED, PASSED, STOPPED, Percentile
from apps.api_keys.models import APIKey
from apps.audit.models import FindingRecord, ScanRecord
from apps.core.htmx import PartialListMixin
from apps.core.owner import OWNER
from apps.core.tabs import TABS
from apps.incidents.models import SecurityIncident
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.models import Organization
from apps.organizations.permissions import Permission
from apps.projects.models import Project

# Name, license, and the file with its text.
OTHERS = (
    ("HTMX", "0BSD", "vendor/htmx.LICENSE"),
    ("Chart.js", "MIT", "vendor/chart.LICENSE"),
    ("Lucide icons", "ISC", "vendor/lucide.LICENSE"),
)
# Pages that not every role may open.
NEEDED = {
    "playground": Permission.PLAYGROUND_USE,
    "audit": Permission.AUDIT_VIEW,
    "settings": Permission.ORGANIZATION_MANAGE,
}
PERIODS = {"1": "24 hours", "7": "7 days", "30": "30 days"}


class HomeView(LoginRequiredMixin, ListView[Organization]):
    """Organization chooser, skipped for people who belong to exactly one."""

    template_name = "dashboard/home.html"
    context_object_name = "organizations"
    paginate_by = 25

    def get_queryset(self) -> Any:
        return Organization.objects.for_user(cast(User, self.request.user))

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        if not cast(User, request.user).is_platform_admin:
            organizations = list(self.get_queryset()[:2])
            if len(organizations) == 1:
                return redirect(organizations[0])
        return super().get(request, *args, **kwargs)


class OverviewView(OrganizationAccessMixin, PartialListMixin, TemplateView):
    template_name = "dashboard/overview.html"
    list_template_name = "dashboard/partials/activity.html"
    list_id = "activity"
    required_permission = Permission.ORGANIZATION_VIEW

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        days = self.request.GET.get("days", "7")
        if days not in PERIODS:
            days = "7"
        since = timezone.now() - timedelta(days=int(days))
        records = ScanRecord.objects.for_organization(self.organization).filter(
            created_at__gte=since
        )
        return super().get_context_data(**kwargs) | {
            "periods": PERIODS,
            "days": days,
            "stats": records.aggregate(
                total=Count("pk"),
                allowed=Count("pk", filter=PASSED),
                sanitized=Count("pk", filter=MASKED),
                blocked=Count("pk", filter=STOPPED),
                critical=Count("pk", filter=Q(risk_level="CRITICAL")),
                incomplete=Count("pk", filter=Q(scan_complete=False)),
                average_ms=Avg("duration_ms"),
                p95_ms=Percentile("duration_ms", fraction=0.95),
            ),
            "threats": FindingRecord.objects.filter(scan__in=records)
            .values("category")
            .annotate(scans=Count("scan", distinct=True))
            .order_by("-scans"),
            "recent": records.exclude(evaluated_decision=Decision.ALLOW)
            .select_related("project")
            .annotate(categories=ArrayAgg("findings__category", distinct=True, default=[]))
            .order_by("-created_at", "pk")[:10],
            "open_incidents": SecurityIncident.objects.for_organization(self.organization)
            .active()
            .count(),
            "project_count": Project.objects.for_organization(self.organization)
            .filter(is_active=True)
            .count(),
            "key_count": APIKey.objects.for_organization(self.organization)
            .active()
            .filter(project__is_active=True)
            .count(),
        }


class AboutView(OrganizationAccessMixin, TemplateView):
    """What the product is for, what each page does, and its license."""

    template_name = "dashboard/about.html"
    required_permission = Permission.ORGANIZATION_VIEW

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        slug = self.organization.slug
        return super().get_context_data(**kwargs) | {
            "pages": [
                (
                    tab,
                    reverse(tab.url, args=[slug])
                    if NEEDED.get(tab.key, self.required_permission) in self.permissions
                    else "",
                )
                for tab in TABS
            ],
            "version": settings.SPECTACULAR_SETTINGS["VERSION"],
            "license": (settings.BASE_DIR / "LICENSE").read_text("utf-8").strip("\n"),
            "others": OTHERS,
            "owner": OWNER,
        }


class OwnerView(OrganizationAccessMixin, TemplateView):
    template_name = "dashboard/owner.html"
    required_permission = Permission.ORGANIZATION_VIEW
    extra_context = {"owner": OWNER}
