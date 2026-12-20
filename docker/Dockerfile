FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base

ENV PATH="/opt/venv/bin:$PATH"
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV UV_PROJECT_ENVIRONMENT=/opt/venv

WORKDIR /workspace

RUN apt-get update \
    && apt-get install -y --no-install-recommends tini \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv==0.13.10

RUN groupadd --gid 10001 zero-auth-lite \
    && useradd --uid 10001 --gid 10001 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin zero-auth-lite \
    && install -d -o 10001 -g 10001 /data /run/zero-auth-lite

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-default-groups --no-install-project --compile-bytecode

COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
RUN python -m compileall -q app alembic

USER 10001:10001

EXPOSE 8000

FROM base AS standalone

ENV ZA_DB_PATH=/data/zero-auth-lite.db
ENV ZA_RUNTIME_DIR=/run/zero-auth-lite

CMD ["python", "-m", "app.standalone"]

# Keep the web server as the default target for Compose and ordinary builds.
FROM base AS server

CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers"]
