# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:0.12.0 AS uv

FROM python:3.12-slim-bookworm AS builder
COPY --from=uv /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra server --no-install-project

FROM python:3.12-slim-bookworm AS app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH=/app/.venv/bin:$PATH
RUN groupadd --system --gid 10001 aegivorn \
    && useradd --system --uid 10001 --gid aegivorn --no-create-home aegivorn
WORKDIR /app
COPY --from=builder /app/.venv ./.venv
COPY manage.py LICENSE ./
COPY docker/gunicorn.conf.py docker/healthcheck.py ./docker/
COPY config ./config
COPY apps ./apps
COPY aegivorn_engine ./aegivorn_engine
COPY templates ./templates
COPY static ./static
COPY security_rules ./security_rules
COPY security_policies ./security_policies
COPY model_configs ./model_configs
# collectstatic imports settings but uses none of these values.
RUN DJANGO_SECRET_KEY=build AEGIVORN_API_KEY_PEPPER=build POSTGRES_PASSWORD=build \
    python manage.py collectstatic --noinput
# A new volume takes over the owner of this directory.
RUN mkdir /quarantine && chown aegivorn:aegivorn /quarantine && chmod 700 /quarantine
USER aegivorn
EXPOSE 8000
CMD ["gunicorn", "config.asgi:application", "--config", "docker/gunicorn.conf.py"]

# Static files are baked in, so they always match the application image.
FROM nginxinc/nginx-unprivileged:1.29-alpine AS nginx
COPY docker/nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY --from=app /app/staticfiles /srv/static
