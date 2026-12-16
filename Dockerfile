# ==============================================================================
# SOC-AIsoar-HybridRAG | Staging & Production Container Image
# Multi-stage, least-privilege, production-hardened Python runtime
# ==============================================================================

FROM python:3.12-slim AS builder

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# Final Runtime Stage
FROM python:3.12-slim AS runtime

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Security: Non-root user with least privilege
RUN groupadd -g 10001 socgroup && \
    useradd -u 10001 -g socgroup -s /bin/bash -m socuser

# Copy installed Python packages from builder
COPY --from=builder /root/.local /home/socuser/.local
ENV PATH=/home/socuser/.local/bin:$PATH
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV PORT=8000
ENV HOST=0.0.0.0

# Copy application source code
COPY --chown=socuser:socgroup . /app

# Ensure directories exist with proper permissions and executable entrypoint
RUN mkdir -p /app/data /app/reports /app/logs /app/chroma_db && \
    chmod +x /app/docker-entrypoint.sh && \
    chown -R socuser:socgroup /app/data /app/reports /app/logs /app/chroma_db

USER socuser

# Health check against ASGI API server
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/api/v1/system/health || exit 1

STOPSIGNAL SIGTERM

EXPOSE 8000

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["api"]
