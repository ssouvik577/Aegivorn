# Contributing

Thank you for helping. Small, focused changes are the easiest to review.

## Setting up

```bash
uv sync --extra server
docker compose -f docker-compose.dev.yml up -d --wait   # PostgreSQL and Redis for tests
uv run pytest
```

[docs/architecture.md](docs/architecture.md) explains how the parts fit together.

## Before you open a pull request

```bash
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest --cov
uv run python manage.py makemigrations --check --dry-run
uv run python benchmarks/run.py
```

After changing templates or `assets/app.css`, also run `python scripts/build_assets.py css`.

## Rules that are not negotiable

- **Fail closed.** A check that did not happen must never look like a check that passed.
- **No content in logs, records or messages.** Store kinds, positions and redacted excerpts.
- **Every tenant page** inherits `OrganizationAccessMixin`, and every new route is entered in `tests/test_access_control.py`.
- **Every API view** names its scopes.
- **No network access that somebody else can direct**, unless the destination is checked like those of providers and webhooks.
- **The engine stays independent** of Django. A test checks this.
- **No numbers without a measurement.** If you state accuracy or speed, add the script that produced it.

## Detection rules

1. Describe the technique, not one sentence. Rules that repeat an example find only that example.
2. Add attacks *and* harmless texts that come close to `benchmarks/datasets/build.py`.
3. Raise the version in the file, run `python benchmarks/run.py`, and include the result.
4. **Do not look at the held-out set while you write rules.** It loses its value the moment somebody tunes against it.

Use invented data: no real names, keys or documents.

## Security problems

See [SECURITY.md](SECURITY.md). Please do not open a public issue for them.

## License

Contributions are made under the [Apache License 2.0](LICENSE).
