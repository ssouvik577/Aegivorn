"""Housekeeping tasks."""

from celery import shared_task
from django.core.management import call_command

from apps.core.health import record_heartbeat


@shared_task(name="core.record_background_heartbeat")
def record_background_heartbeat() -> None:
    """Runs only if both beat and a worker are alive, which is what it proves."""
    record_heartbeat()


@shared_task(name="core.clear_expired_sessions")
def clear_expired_sessions() -> None:
    call_command("clearsessions")
