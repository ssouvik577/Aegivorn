"""Membership changes."""

from __future__ import annotations

import logging
import smtplib

from django.contrib.auth.tokens import default_token_generator
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.http import HttpRequest
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from apps.accounts.models import User
from apps.audit.services import record_event
from apps.organizations.models import Organization, OrganizationMembership, Role

logger = logging.getLogger("aegivorn.organizations")


class MembershipError(Exception):
    """A change that would break a membership rule. The message is for users."""


def add_member(*, organization: Organization, email: str, role: Role, actor: User) -> User:
    """Add a person by email, creating a password-less account if none exists."""
    email = User.objects.normalize_email(email)
    with transaction.atomic():
        user = User.objects.filter(email=email).first()
        if user is None:
            try:
                with transaction.atomic():
                    user = User.objects.create_user(email)
            except IntegrityError:  # created concurrently
                user = User.objects.get(email=email)
        _, created = OrganizationMembership.objects.get_or_create(
            organization=organization, user=user, defaults={"role": role}
        )
        if not created:
            raise MembershipError("This person is already a member.")
    record_event(
        "member_added",
        actor_id=actor.pk,
        organization_id=organization.pk,
        subject_id=user.pk,
        role=role.value,
    )
    return user


def send_member_added_email(
    request: HttpRequest, *, user: User, organization: Organization
) -> bool:
    """Tell ``user`` about the membership, with a setup link if one is needed.

    Returns whether the message was handed to the mail server.
    """
    if not user.is_active:
        return True
    if user.has_usable_password():
        link = request.build_absolute_uri(organization.get_absolute_url())
    else:
        uid = urlsafe_base64_encode(force_bytes(user.pk))
        token = default_token_generator.make_token(user)
        path = reverse("accounts:password_reset_confirm", args=[uid, token])
        link = request.build_absolute_uri(path)
    body = render_to_string(
        "accounts/email/member_added.txt",
        {"user": user, "organization": organization, "link": link},
    )
    try:
        send_mail("You have been given access to Aegivorn", body, None, [user.email])
    except (OSError, smtplib.SMTPException) as exc:
        logger.error("could not send membership email", extra={"error": type(exc).__name__})
        return False
    return True


def _lock_membership(membership: OrganizationMembership) -> OrganizationMembership:
    """Lock the organization, then reload the membership.

    Locking the organization serializes membership changes, so two requests
    cannot each demote one of the last two administrators.
    """
    Organization.objects.select_for_update().get(pk=membership.organization_id)
    return OrganizationMembership.objects.get(pk=membership.pk)


def _require_other_admin(membership: OrganizationMembership) -> None:
    others = OrganizationMembership.objects.filter(
        organization_id=membership.organization_id, role=Role.ORG_ADMIN, user__is_active=True
    ).exclude(pk=membership.pk)
    if not others.exists():
        raise MembershipError("An organization needs at least one administrator.")


@transaction.atomic
def change_role(*, membership: OrganizationMembership, role: Role, actor: User) -> None:
    membership = _lock_membership(membership)
    if membership.role == role:
        return
    if membership.role == Role.ORG_ADMIN:
        _require_other_admin(membership)
    membership.role = role
    membership.save(update_fields=["role", "updated_at"])
    record_event(
        "member_role_changed",
        actor_id=actor.pk,
        organization_id=membership.organization_id,
        subject_id=membership.user_id,
        role=role.value,
    )


@transaction.atomic
def remove_member(*, membership: OrganizationMembership, actor: User) -> None:
    membership = _lock_membership(membership)
    if membership.role == Role.ORG_ADMIN:
        _require_other_admin(membership)
    organization_id, user_id = membership.organization_id, membership.user_id
    membership.delete()
    record_event(
        "member_removed", actor_id=actor.pk, organization_id=organization_id, subject_id=user_id
    )
