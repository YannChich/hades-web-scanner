# WebScan — Dockerfile
# Build context must be the webscan/ directory:
#   docker build -f docker/Dockerfile -t webscan .

FROM python:3.13-slim

# ── System dependencies ────────────────────────────────────────────────────
# nmap       : the optional `nmap_scan` integration (scanner/integrations/nmap_scan.py)
# chromium   : Playwright installs its own bundled Chromium + the OS libs it needs below
#              (`playwright install --with-deps`), so no GTK/font libs are needed here.
# build deps : gcc + libffi-dev/libssl-dev as a fallback for any dependency without a
#              prebuilt wheel (cryptography/cffi normally ship manylinux wheels).
# NOTE: the former libpango/libcairo/libgdk-pixbuf/fonts-liberation libs were for weasyprint,
#       which Hades does not depend on; they are dropped. libgdk-pixbuf2.0-0 in particular was
#       renamed in Debian trixie (the current python:3.11-slim base), which broke this build.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        gcc \
        libffi-dev \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ── Python dependencies ────────────────────────────────────────────────────
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install Playwright's bundled Chromium + all required OS libraries in one step
RUN playwright install --with-deps chromium

# ── Application code ───────────────────────────────────────────────────────
COPY . .

# Ensure `import scanner.*` and `import config` resolve from /app
ENV PYTHONPATH=/app

# Output directories (volumes will overlay these at runtime)
RUN mkdir -p logs reports wordlists

# ── Entrypoint ─────────────────────────────────────────────────────────────
ENTRYPOINT ["python", "main.py"]
