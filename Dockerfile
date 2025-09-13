# Ubuntu 22.04 LTS (Jammy) - EXACT MATCH with Local WSL2
FROM ubuntu:22.04

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV DEBIAN_FRONTEND=noninteractive

WORKDIR /app

# Update and install system dependencies (same as local Ubuntu jammy)
RUN apt-get update && apt-get install -y \
    python3.10 \
    python3.10-dev \
    python3-pip \
    postgresql-client \
    curl \
    wget \
    build-essential \
    libpq-dev \
    htop \
    procps \
    net-tools \
    perl \
    unzip \
    git \
    make \
    gcc \
    ca-certificates \
    nmap \
    nikto \
    tzdata \
    && rm -rf /var/lib/apt/lists/*

# Set timezone (same as your location - Indonesia)
ENV TZ=Asia/Jakarta
RUN ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone

# Create python3 symlink (same as local)
RUN ln -sf /usr/bin/python3.10 /usr/bin/python3
RUN ln -sf /usr/bin/python3 /usr/bin/python

# Install Python dependencies
COPY requirements.txt /app/
RUN pip3 install --no-cache-dir -r requirements.txt

# Copy project
COPY . /app/

# Create directories
RUN mkdir -p /app/static /app/media

# Create non-root user
RUN useradd --create-home --shell /bin/bash scanner
RUN chown -R scanner:scanner /app

EXPOSE 8000
USER scanner

CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]
