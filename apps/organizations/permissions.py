"""What each role may do. The only place where roles are interpreted."""

from __future__ import annotations

from enum import StrEnum

from apps.accounts.models import User
from apps.organizations.models import Organization, OrganizationMembership, Role


class Permission(StrEnum):
    ORGANIZATION_VIEW = "organization.view"
    ORGANIZATION_MANAGE = "organization.manage"
    MEMBER_VIEW = "member.view"
    MEMBER_MANAGE = "member.manage"
    PROJECT_VIEW = "project.view"
    PROJECT_MANAGE = "project.manage"
    PROJECT_DELETE = "project.delete"
    API_KEY_VIEW = "api_key.view"
    API_KEY_MANAGE = "api_key.manage"
    PLAYGROUND_USE = "playground.use"
    POLICY_VIEW = "policy.view"
    POLICY_MANAGE = "policy.manage"
    PROVIDER_VIEW = "provider.view"
    PROVIDER_MANAGE = "provider.manage"
    EVENT_VIEW = "event.view"
    INCIDENT_MANAGE = "incident.manage"
    WEBHOOK_VIEW = "webhook.view"
    WEBHOOK_MANAGE = "webhook.manage"
    DOCUMENT_VIEW = "document.view"
    DOCUMENT_MANAGE = "document.manage"
    AUDIT_VIEW = "audit.view"


_READ = frozenset(
    {
        Permission.ORGANIZATION_VIEW,
        Permission.MEMBER_VIEW,
        Permission.PROJECT_VIEW,
        Permission.API_KEY_VIEW,
        Permission.POLICY_VIEW,
        Permission.PROVIDER_VIEW,
        Permission.EVENT_VIEW,
        Permission.WEBHOOK_VIEW,
        Permission.DOCUMENT_VIEW,
    }
)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ORG_ADMIN: frozenset(Permission),
    Role.SECURITY_ANALYST: _READ
    | {
        Permission.PLAYGROUND_USE,
        Permission.POLICY_MANAGE,
        Permission.INCIDENT_MANAGE,
        Permission.AUDIT_VIEW,
        Permission.DOCUMENT_MANAGE,
    },
    Role.DEVELOPER: _READ
    | {
        Permission.PROJECT_MANAGE,
        Permission.API_KEY_MANAGE,
        Permission.PLAYGROUND_USE,
        Permission.DOCUMENT_MANAGE,
    },
    Role.AUDITOR: _READ | {Permission.AUDIT_VIEW},
}


def permissions_for(user: User, organization: Organization) -> frozenset[Permission]:
    """Permissions of ``user`` in ``organization``; empty for outsiders."""
    if user.is_platform_admin:
        return frozenset(Permission)
    if not user.is_active or not organization.is_active:
        return frozenset()
    role = (
        OrganizationMembership.objects.filter(user=user, organization=organization)
        .values_list("role", flat=True)
        .first()
    )
    return ROLE_PERMISSIONS[Role(role)] if role else frozenset()
