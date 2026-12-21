"""Container health check. Sends an allowed Host header, which Django requires."""

import os
import sys
import urllib.request

host = os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost").split(",")[0].strip().lstrip(".")
request = urllib.request.Request("http://127.0.0.1:8000/health/live/", headers={"Host": host})
with urllib.request.urlopen(request, timeout=3) as response:  # noqa: S310  # nosec B310 - constant URL
    sys.exit(0 if response.status == 200 else 1)
