# Multi-stage Dockerfile for Sentinel (optimized for local Docker & Altare.gg Free Tier)
FROM node:22-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SENTINEL_HOST=0.0.0.0 \
    SENTINEL_PORT=8080

WORKDIR /app

# Run as non-root least-privilege user (Project Plan Section 8)
RUN groupadd --gid 1000 sentinel && useradd --uid 1000 --gid sentinel --create-home sentinel

COPY pyproject.toml requirements.txt README.md LICENSE ./
RUN pip install --no-cache-dir -r requirements.txt

COPY config/ ./config/
COPY fixtures/ ./fixtures/
COPY sentinel/ ./sentinel/
COPY scripts/ ./scripts/
COPY --from=frontend-builder /build/sentinel/app/static ./sentinel/app/static

RUN pip install --no-cache-dir -e . --no-deps && \
    mkdir -p /app/sentinel_data && \
    chown -R sentinel:sentinel /app

USER sentinel
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)" || exit 1

CMD ["uvicorn", "sentinel.app.api:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1"]
