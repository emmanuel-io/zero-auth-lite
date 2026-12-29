FROM python:3.13.18-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
WORKDIR /service
ENV PATH="/service/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir uv==0.14.0
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY demo ./demo
USER 10002:10002
CMD ["uvicorn", "demo.server:create_app", "--factory", "--host", "127.0.0.1", "--port", "8101", "--no-access-log", "--no-proxy-headers"]
