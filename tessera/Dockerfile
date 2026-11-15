FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    postgresql-client \
    curl \
    && rm -rf /var/lib/apt/lists/*
# curl is required by the HEALTHCHECK below. python:3.11-slim does not ship
# it, so without this the health check could only ever fail and the container
# was permanently unhealthy.

# Copy requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY tessera/ ./tessera/
COPY integration/ ./integration/
COPY api_server.py .
# .env is deliberately NOT copied: it is gitignored, so this failed any build
# from a clean checkout, and baking secrets into an image is wrong regardless.
# Supply configuration at runtime via environment variables or a mounted
# Secret -- see ops/internal/secrets_env.md for the required variables.

RUN mkdir -p /app/data /app/logs

RUN useradd --create-home --uid 10002 tessera \
    && chown -R tessera:tessera /app
USER tessera

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8000/health || exit 1

CMD ["python", "api_server.py"]
