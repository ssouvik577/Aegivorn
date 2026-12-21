"""Gunicorn with Uvicorn workers."""

import os

bind = "0.0.0.0:8000"
worker_class = "uvicorn_worker.UvicornWorker"
workers = int(os.environ.get("WEB_CONCURRENCY", "2"))
timeout = 60
graceful_timeout = 30
keepalive = 5
# The control socket needs a writable home directory, which containers lack.
control_socket_disable = True
max_requests = 5000
max_requests_jitter = 500
worker_tmp_dir = "/dev/shm"  # noqa: S108  # nosec B108 - heartbeat files belong on a tmpfs

# The application writes its own structured request log. This one would record
# raw paths, which can contain password reset tokens.
accesslog = None
errorlog = "-"

# Proxies whose X-Forwarded-* headers are believed. In Compose only nginx can
# reach this port, and it overwrites those headers.
forwarded_allow_ips = os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1")
