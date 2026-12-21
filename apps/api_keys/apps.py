from django.apps import AppConfig


class ApiKeysConfig(AppConfig):
    name = "apps.api_keys"
    verbose_name = "API keys"

    def ready(self) -> None:
        from apps.api_keys import schema  # noqa: F401, PLC0415 - registers the extension
