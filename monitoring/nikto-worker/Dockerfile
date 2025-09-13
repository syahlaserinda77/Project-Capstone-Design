# Ubuntu-based Nikto Worker - EXACT MATCH with Local Environment
FROM ubuntu:22.04

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV DEBIAN_FRONTEND=noninteractive

# Install system dependencies (same as local Ubuntu)
RUN apt-get update && apt-get install -y \
    python3.10 \
    python3.10-dev \
    python3-pip \
    curl \
    wget \
    perl \
    nikto \
    make \
    gcc \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create python3 symlink
RUN ln -sf /usr/bin/python3.10 /usr/bin/python3
RUN ln -sf /usr/bin/python3 /usr/bin/python

WORKDIR /app

# Copy worker files
COPY requirements.txt /app/
COPY worker.py /app/

# Install Python dependencies
RUN pip3 install --no-cache-dir -r requirements.txt

# Create non-root user
RUN useradd --create-home --shell /bin/bash nikto_worker
RUN chown -R nikto_worker:nikto_worker /app

USER nikto_worker

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import redis; redis.Redis.from_url('${REDIS_URL}').ping()" || exit 1

CMD ["python", "worker.py"]