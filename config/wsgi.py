import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.development")

application = get_wsgi_application()

# After Django is set up. Slow detectors load now instead of during a request.
from apps.gateway.engine import warm_up  # noqa: E402

warm_up()
