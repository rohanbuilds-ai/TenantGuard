# Contributing to TenantGuard

Thank you for your interest in contributing to TenantGuard.

## Development Setup

TenantGuard requires Python 3.12 or 3.13 and [`uv`](https://docs.astral.sh/uv/).

```bash
uv sync
```

For live Qdrant + OpenFGA + Redis integration tests:

```bash
uv sync --extra live --frozen
```

## Quality & Verification Gates

Before opening a pull request, run:

```bash
uv run ruff check src tests
uv run mypy src tests
uv run pytest -v -m "not live"
```

If modifying live adapters or `docker/compose.yaml`, also verify live integration tests against the isolated Docker lab:

```bash
docker compose -p tenantguard_dev -f docker/compose.yaml up -d --wait
TENANTGUARD_RUN_LIVE=1 uv run --no-sync pytest -v -m live
docker compose -p tenantguard_dev -f docker/compose.yaml down --remove-orphans
```

## Contribution Rules

- Use **synthetic fixtures only**—never commit real customer data, API keys, or credentials.
- Preserve strict typing (`mypy --strict`), Pydantic `extra="forbid"`, and fail-closed five-state verdict semantics (`PASS`, `FAIL`, `ERROR`, `UNSUPPORTED`, `INCONCLUSIVE`).
- Never hardcode verdicts based on adapter or configuration identifiers.
