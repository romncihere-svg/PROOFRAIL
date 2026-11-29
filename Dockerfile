FROM python:3.12-slim-bookworm AS builder

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends gcc libpq-dev && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim-bookworm AS runtime

WORKDIR /app
RUN groupadd --gid 10001 proofrail && useradd --uid 10001 --gid 10001 --create-home proofrail \
    && apt-get update && apt-get install -y --no-install-recommends libpq5 curl && rm -rf /var/lib/apt/lists/*

COPY --from=builder /install /usr/local
COPY --chown=proofrail:proofrail src ./src
COPY --chown=proofrail:proofrail migrations ./migrations
COPY --chown=proofrail:proofrail alembic.ini pyproject.toml ./

USER proofrail
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --retries=3 CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1
CMD ["uvicorn", "proofrail.main:app", "--host", "0.0.0.0", "--port", "8000"]
