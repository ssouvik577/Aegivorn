"""Re-encrypts credentials, webhook secrets and stored documents with the first key."""

from typing import Any

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from apps.documents import storage
from apps.documents.models import Document
from apps.providers import crypto
from apps.providers.models import ProviderConfiguration
from apps.webhooks.models import WebhookConfiguration


class Command(BaseCommand):
    help = "Run after putting a new key first in AEGIVORN_ENCRYPTION_KEYS; then drop the old one."

    @transaction.atomic
    def handle(self, *args: Any, **options: Any) -> None:
        providers = ProviderConfiguration.objects.select_for_update().exclude(
            encrypted_credential=""
        )
        count = 0
        for provider in providers:
            try:
                provider.encrypted_credential = crypto.rotate(provider.encrypted_credential)
            except crypto.CredentialError as exc:
                raise CommandError(f"Provider {provider.pk}: {exc} Nothing was changed.") from exc
            provider.save(update_fields=["encrypted_credential", "updated_at"])
            count += 1
        for webhook in WebhookConfiguration.objects.select_for_update():
            try:
                webhook.encrypted_secret = crypto.rotate(webhook.encrypted_secret)
            except crypto.CredentialError as exc:
                raise CommandError(f"Webhook {webhook.pk}: {exc} Nothing was changed.") from exc
            webhook.save(update_fields=["encrypted_secret", "updated_at"])
            count += 1
        files = 0
        # Writing a file twice does no harm, so an interrupted run can be repeated.
        for document in Document.objects.filter(file_deleted_at=None).iterator():
            try:
                data = storage.read(document.pk, expected_sha256=document.sha256)
            except storage.StorageError as exc:
                raise CommandError(f"Document {document.pk}: {exc}.") from exc
            storage.write(document.pk, data)
            files += 1
        self.stdout.write(f"{count} credentials and {files} files re-encrypted.")
