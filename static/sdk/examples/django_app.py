"""Django: a view that scans what comes in, and one that receives webhooks.

    python django_app.py runserver 9000

In a project of yours, take over the two views and the function ``aegivorn``.
"""

import json
import os
import sys
from functools import lru_cache

import django
from aegivorn import (
    AegivornClient,
    AegivornError,
    ContentBlockedError,
    WebhookSignatureError,
    verify_webhook,
)
from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST


@lru_cache(maxsize=1)
def aegivorn() -> AegivornClient:
    """One client per process, made after the server has forked."""
    return AegivornClient(os.environ["AEGIVORN_API_KEY"], os.environ["AEGIVORN_URL"])


@csrf_exempt  # this example has no sessions; keep the protection where you use them
@require_POST
def feedback(request: HttpRequest) -> HttpResponse:
    try:
        text = str(json.loads(request.body)["text"])
    except (ValueError, KeyError, TypeError):
        return JsonResponse({"detail": "Send JSON with a text."}, status=400)
    try:
        text = aegivorn().scan_input(text).text_or_raise(text)
    except ContentBlockedError:
        return JsonResponse({"detail": "This text cannot be processed."}, status=422)
    except AegivornError:
        return JsonResponse({"detail": "Temporarily unavailable."}, status=503)
    return JsonResponse({"accepted": text})


@csrf_exempt  # the signature proves where the message comes from
@require_POST
def webhook(request: HttpRequest) -> HttpResponse:
    try:
        message = verify_webhook(
            request.body,
            request.headers.get("X-Aegivorn-Signature", ""),
            secret=os.environ["AEGIVORN_WEBHOOK_SECRET"],
        )
    except WebhookSignatureError:
        return HttpResponse(status=400)
    # Answer quickly and do the work later. The same message can arrive twice:
    # request.headers["X-Aegivorn-Delivery"] tells.
    print(message["event"], message["data"])
    return HttpResponse(status=204)


urlpatterns = [path("feedback/", feedback), path("webhook/", webhook)]

if __name__ == "__main__":
    settings.configure(
        ROOT_URLCONF=__name__,
        ALLOWED_HOSTS=["localhost", "127.0.0.1"],
        SECRET_KEY="only-for-this-example",  # noqa: S106
    )
    django.setup()
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)
