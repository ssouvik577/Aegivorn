"""Logs authentication events."""

from typing import Any

from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from apps.accounts.models import User
from apps.audit.services import record_event


@receiver(user_logged_in)
def _logged_in(sender: Any, user: User, **kwargs: Any) -> None:
    record_event("login_succeeded", actor_id=user.pk)


@receiver(user_logged_out)
def _logged_out(sender: Any, user: User | None, **kwargs: Any) -> None:
    if user is not None:
        record_event("logout", actor_id=user.pk)


@receiver(user_login_failed)
def _login_failed(sender: Any, credentials: dict[str, Any], **kwargs: Any) -> None:
    # The attempted address is left out: users sometimes type a password there.
    record_event("login_failed")
