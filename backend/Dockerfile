# Multi-stage Dockerfile for CYBERSEV-AI FastAPI Backend Server
FROM python:3.11-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.11-slim AS runner

WORKDIR /app

RUN addgroup --system cybersev && adduser --system --group cybersev

COPY --from=builder /install /usr/local

COPY alembic.ini /app/alembic.ini
COPY backend /app/backend
COPY src /app/src
COPY scripts /app/scripts
COPY models /app/models
COPY data/processed /app/data/processed
COPY data/raw /app/data/raw

ENV PYTHONPATH=/app
ENV ENVIRONMENT=production
ENV PORT=8000
ENV UVICORN_WORKERS=1

RUN mkdir -p /app/data/interim /app/data/uploads /var/data/cybersev/uploads /var/data/cybersev/threat_intel \
    && chmod 0755 /app/backend/docker-entrypoint.sh \
    && chown -R cybersev:cybersev /app /var/data/cybersev

EXPOSE 8000
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/v1/ready')" || exit 1

ENTRYPOINT ["/app/backend/docker-entrypoint.sh"]
# Initialize mounted persistent disk permissions if root, drop to non-root `cybersev`, migrate schema, then exec uvicorn as PID 1
CMD ["sh", "-c", "alembic upgrade head && exec python -m uvicorn backend.app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers ${UVICORN_WORKERS:-1}"]
