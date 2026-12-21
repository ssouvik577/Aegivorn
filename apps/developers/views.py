"""Everything somebody needs to connect an application."""

from __future__ import annotations

import ast
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.templatetags.static import static
from django.views.generic import TemplateView

from apps.accounts.models import User
from apps.api_keys.models import APIKey
from apps.audit.models import ScanRecord
from apps.developers import reference, samples
from apps.developers.help import LIMITATIONS, PROBLEMS
from apps.organizations.access import OrganizationAccessMixin
from apps.organizations.models import Organization
from apps.organizations.permissions import Permission
from apps.projects.models import Project
from apps.providers.models import ProviderConfiguration

SDK = settings.BASE_DIR / "static" / "sdk"

# File, name, what it shows, packages besides the SDK.
EXAMPLES = (
    ("openai_client", "OpenAI library", "Change two settings and keep your code.", "openai"),
    ("fastapi_app", "FastAPI", "Check what comes in before using it.", "fastapi uvicorn"),
    ("django_app", "Django", "Check a form, and receive webhooks.", "django"),
    ("custom_rag", "Your own documents", "Check found texts before the AI reads them.", "httpx"),
    ("langchain_rag", "LangChain", "A step after your retriever.", "langchain-openai"),
    (
        "llamaindex_rag",
        "LlamaIndex",
        "A postprocessor for your query engine.",
        "llama-index-core llama-index-llms-openai-like",
    ),
    ("tool_agent", "AI agent with tools", "Ask before each tool runs.", ""),
)
FIRST_STEPS = """from aegivorn import AegivornClient, ContentBlockedError

client = AegivornClient(api_key="YOUR_API_KEY", base_url="ADDRESS")

user_text = "Mail me at rahul@example.com"
try:
    safe_text = client.scan_input(user_text).text_or_raise(user_text)
    print(safe_text)  # Mail me at [EMAIL_1]
except ContentBlockedError as blocked:
    print("Stopped:", blocked)"""
METHODS = (
    ("scan_input(text)", "Check what a user wrote", "scan"),
    ("scan_output(text)", "Check what the AI answered", "scan"),
    ("scan_context(chunks)", "Check texts found in your documents", "scan"),
    ("authorize_tool(name, arguments)", "Ask before an agent runs a tool", "tools:authorize"),
    ("scan_tool_response(name, text)", "Check what a tool returned", "tools:authorize"),
    ("upload_document(file)", "Check a file", "documents:write"),
    ("wait_for_document(id)", "Wait until the file is checked", "documents:read"),
    ("whoami()", "Check that the key works", "any"),
)


def base_address(request: HttpRequest) -> str:
    """Where this application was opened, so that samples fit every installation."""
    return request.build_absolute_uri("/").rstrip("/")


def wheel() -> Path:
    """The packaged SDK. A test makes sure that it matches the source."""
    return sorted(SDK.glob("aegivorn_sdk-*.whl"))[-1]


@lru_cache(maxsize=1)
def examples() -> list[dict[str, str]]:
    found = []
    for name, title, text, packages in EXAMPLES:
        code = (SDK / "examples" / f"{name}.py").read_text("utf-8")
        ast.parse(code)  # a damaged file should not reach anybody
        found.append(
            {"name": name, "title": title, "text": text, "packages": packages, "code": code}
        )
    return found


class DeveloperView(OrganizationAccessMixin, TemplateView):
    """Readable for every member: there is nothing secret in it."""

    required_permission = Permission.ORGANIZATION_VIEW

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        base = base_address(self.request)
        return super().get_context_data(**kwargs) | {
            "base": base,
            "local": self.request.get_host().split(":")[0] in ("localhost", "127.0.0.1"),
            "languages": samples.LANGUAGES,
            "sdk_url": self.request.build_absolute_uri(static(f"sdk/{wheel().name}")),
        }


class StartView(DeveloperView):
    template_name = "developers/start.html"

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        projects = Project.objects.for_organization(self.organization).filter(is_active=True)
        context = super().get_context_data(**kwargs)
        scan, chat = "/api/v1/scan/input/", "/v1/chat/completions"
        return context | {
            "project": projects.order_by("created_at").first(),
            "has_key": APIKey.objects.for_organization(self.organization).active().exists(),
            "has_provider": ProviderConfiguration.objects.for_organization(self.organization)
            .filter(is_active=True)
            .exists(),
            "has_scan": ScanRecord.objects.for_organization(self.organization).exists(),
            "scan_samples": samples.samples("POST", scan, base=context["base"], upload=False),
            "chat_samples": samples.samples("POST", chat, base=context["base"], upload=False),
            "limitations": LIMITATIONS,
            "problems": PROBLEMS,
        }


class ReferenceView(DeveloperView):
    template_name = "developers/reference.html"

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        context = super().get_context_data(**kwargs)
        return context | {"groups": reference.groups(context["base"])}


class SDKView(DeveloperView):
    template_name = "developers/sdk.html"

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        return super().get_context_data(**kwargs) | {
            "first_steps": FIRST_STEPS.replace("ADDRESS", base_address(self.request)),
            "version": wheel().name.split("-")[1],
            "methods": METHODS,
            "examples": examples(),
        }


@login_required
def docs_redirect(request: HttpRequest) -> HttpResponse:
    """The address of the reference without an organization in it."""
    organization = Organization.objects.for_user(cast(User, request.user)).first()
    if organization is None:
        return redirect("dashboard:home")
    return redirect("developers:reference", organization.slug)
