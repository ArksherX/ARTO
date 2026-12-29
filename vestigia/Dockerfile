# Vestigia Production Docker Image
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first (for layer caching)
# Make sure you create this file first (see below)
COPY requirements-prod.txt .

# Install Python dependencies (slim: no dashboard deps)
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements-prod.txt

# Copy application code
COPY . .

# Create necessary directories and set permissions
RUN mkdir -p data backups logs
RUN useradd -m -u 1000 vestigia && \
    chown -R vestigia:vestigia /app

USER vestigia

EXPOSE 8002

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl --fail http://localhost:8002/health || exit 1

# Inside a container the server must accept connections from outside it; publish the port only where you want it.
ENV ARTO_BIND_HOST=0.0.0.0
CMD ["python", "api_server.py"]

LABEL version="1.0" \
      description="Vestigia - Immutable AI Observability Ledger"
