FROM python:3.13.18-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS base

ENV PATH="/opt/venv/bin:$PATH"
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV UV_PROJECT_ENVIRONMENT=/opt/venv

WORKDIR /workspace

RUN apt-get update \
    && apt-get install -y --no-install-recommends tini \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv==0.14.0

RUN groupadd --gid 10001 zero-auth-lite \
    && useradd --uid 10001 --gid 10001 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin zero-auth-lite \
    && install -d -o 10001 -g 10001 /data /run/zero-auth-lite

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-default-groups --no-install-project --compile-bytecode

COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
RUN find app alembic -type d -exec chmod 755 {} + \
    && python -m compileall -q app alembic

USER 10001:10001

EXPOSE 8000

FROM base AS standalone

ENV ZA_DB_PATH=/data/zero-auth-lite.db
ENV ZA_RUNTIME_DIR=/run/zero-auth-lite

CMD ["python", "-m", "app.standalone"]

FROM standalone AS mcp-demo
USER root
RUN uv sync --frozen --no-default-groups --group mcp-demo --no-install-project --compile-bytecode
COPY examples/mcp/demo ./demo
COPY examples/mcp/embedded/__init__.py examples/mcp/embedded/__main__.py \
    examples/mcp/embedded/profile.py examples/mcp/embedded/web.py ./embedded/
RUN find demo embedded -type d -exec chmod 755 {} +
USER 10001:10001
CMD ["/usr/bin/tini", "--", "python", "-m", "embedded"]

# Keep the web server as the default target for Compose and ordinary builds.
FROM base AS server

CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers"]
