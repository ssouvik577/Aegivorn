# Deployment

Aegivorn is in development. Its rules miss more than half of all attacks ([model-evaluation.md](model-evaluation.md)), and nobody else has reviewed its security. How much load to expect is in [performance.md](performance.md). Start in monitor mode and keep other safeguards.

## Local

```bash
cp .env.example .env
docker compose up --build -d --wait
docker compose exec web python manage.py createsuperuser
```

Open <http://localhost:8000>. Email, such as invitations and password resets, is printed to the log: `docker compose logs web`.

## Production settings

Set in `.env`:

| Variable | Value |
|---|---|
| `DJANGO_SETTINGS_MODULE` | `config.settings.production` |
| `DJANGO_SECRET_KEY` | `python -c "import secrets; print(secrets.token_urlsafe(64))"` |
| `AEGIVORN_API_KEY_PEPPER` | A second value made the same way |
| `AEGIVORN_ENCRYPTION_KEYS` | `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` |
| `AEGIVORN_UPSTREAM_ALLOWLIST` | Origins of your model providers |
| `AEGIVORN_WEBHOOK_PRIVATE_HOSTS` | Only if webhooks have to reach internal hosts |
| `POSTGRES_PASSWORD` | `python -c "import secrets; print(secrets.token_urlsafe(24))"` |
| `DJANGO_ALLOWED_HOSTS` | The public host name, first in the list: the health check uses it |
| `PUBLIC_SCHEME` | `https` |
| `AEGIVORN_BIND` | Where your TLS terminator reaches nginx, for example `127.0.0.1:8000` |
| `EMAIL_*`, `DEFAULT_FROM_EMAIL` | Your mail server |

The application refuses to start with short or example secrets.

**Keep the pepper and the encryption key safe, and separate from database backups.** Losing the pepper invalidates every API key and the fingerprints of protected texts; losing the encryption key means entering all provider credentials again.

To change the encryption key, put the new one first, `new,old`, restart, run `docker compose exec web python manage.py rotate_encryption`, which covers credentials, webhook secrets and stored files, then remove the old one and restart.

`DJANGO_SECRET_KEY` can be changed at any time; doing so signs everyone out and voids open reset links.

PostgreSQL applies `POSTGRES_PASSWORD` only when it creates its volume. To change it later, also run `ALTER ROLE` in the database.

### TLS

The bundled nginx speaks plain HTTP and expects something in front of it to terminate TLS. `PUBLIC_SCHEME=https` tells Django that users connect securely. It is your statement about the deployment, not something read from a request, so do not publish the plain port at the same time.

Behind a load balancer, nginx sees the balancer's address for every client, which would make all users share one login limit. Configure nginx's `set_real_ip_from` and `real_ip_header` for your balancer in `docker/nginx/default.conf.template`.

HSTS starts at one hour. Raise `DJANGO_HSTS_SECONDS` once HTTPS is known to work.

## Operation

| Endpoint | Meaning |
|---|---|
| `/health/live/` | The process responds |
| `/health/ready/` | 503 if PostgreSQL or Redis is unreachable. Also reports whether beat and a worker are running, without failing for it |

`/metrics/` serves Prometheus metrics to callers that send `Authorization: Bearer` with the value of `AEGIVORN_METRICS_TOKEN`. Without that setting it answers 404.

Logs are JSON lines on standard output. `request_id` matches the `X-Request-ID` response header.

Migrations run in the `migrate` service before the others start. To upgrade, back up, then run `docker compose up --build -d --wait`.

`worker` sends webhooks and needs a way out to their addresses. `document-worker` must keep to the internal network only, and `quarantine` needs no backup: its files are temporary.

`beat` must have one instance. `web` and `worker` can be scaled; keep `DB_POOL_MAX_SIZE × WEB_CONCURRENCY × web instances` below PostgreSQL's `max_connections`.

## Backup

PostgreSQL holds everything that cannot be recreated. Redis holds counters, cache and queued tasks.

These commands work in every shell, PowerShell included:

```bash
mkdir backup
docker compose exec db pg_dump -U aegivorn -Fc --exclude-table-data=django_session -f /tmp/aegivorn.dump aegivorn
docker compose cp db:/tmp/aegivorn.dump backup/aegivorn.dump
docker compose exec db rm /tmp/aegivorn.dump
```

**A dump is confidential.** It holds email addresses, password hashes, records and encrypted provider credentials. Whoever also has your `.env` can decrypt those credentials, and so can anybody if you still use the example secrets. Git ignores the directory `backup`.

### Restore

This replaces everything in the database:

```bash
docker compose stop web worker document-worker beat
docker compose up -d --wait db
docker compose cp backup/aegivorn.dump db:/tmp/aegivorn.dump
docker compose exec db pg_restore -U aegivorn -d aegivorn --clean --if-exists /tmp/aegivorn.dump
docker compose exec -u root db rm /tmp/aegivorn.dump
docker compose up --build -d --wait
```

On a new computer, leave out the first line. Uploaded files are not part of a dump; only the results of their scans are. Everybody has to sign in again.

A restored database needs the same `AEGIVORN_API_KEY_PEPPER` and `AEGIVORN_ENCRYPTION_KEYS`.
