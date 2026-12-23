# Pinned to an exact digest of the stable Debian-based image.
# (The Snyk PRs proposing python:3.16-rc-alpine are deliberately not applied:
# a release candidate on musl would break the platform's wheels.)
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

WORKDIR /app

# Install minimal system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    dnsutils \
    libffi8 \
    tesseract-ocr \
    && rm -rf /var/lib/apt/lists/*

# Create non-root dedicated security user and group
RUN groupadd -r swa && useradd -r -g swa -d /app -s /sbin/nologin -c "SWA System User" swa

# Install Python requirements
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt && \
    python -c "import pyvips, piexif, typst, pypdf; pyvips.Image.black(1, 1).jpegsave_buffer(); typst.compile(b'SNMK', ignore_system_fonts=True)"

# Copy source code and prepare data directory
COPY . .
RUN mkdir -p /data && chown -R swa:swa /app /data

# Default persistent database location & host configuration
ENV SWA_DB_PATH=/data/swa_data.db
ENV SWA_HOST=0.0.0.0
ENV SWA_PORT=8000
ENV DOCKER_CONTAINER=1
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Run as unprivileged non-root user
USER swa

# Expose Web Interface Port
EXPOSE 8000

# Health check: the first boot imports the whole platform, so give it time.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD curl -f http://127.0.0.1:8000/health || exit 1

# Run SWA AI
CMD ["python", "run.py"]
