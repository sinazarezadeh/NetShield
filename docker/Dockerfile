FROM python:3.11-slim

# Runtime dependencies for packet capture and iptables
RUN apt-get update && apt-get install -y --no-install-recommends \
        iptables \
        tcpdump \
        libpcap-dev \
        libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies first (layer cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project source
COPY . .

# Create runtime directories
RUN mkdir -p logs models

# Default: start the detection engine
CMD ["python", "main.py", "start"]
