# ASTRA backend (FastAPI) for hosting, e.g. Render's free web service.
# The web interface is deployed separately (Vercel); see docs/DEPLOYMENT.md.

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# OpenCV (used only by OCR) needs these shared libraries.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgl1 libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app
COPY data/knowledge/mitre.db ./data/knowledge/mitre.db
COPY data/knowledge/attack_mappings.json ./data/knowledge/attack_mappings.json
COPY data/samples ./data/samples

# Run as an unprivileged user [OWASP A05].
RUN useradd --create-home astra \
    && mkdir -p data/uploads logs \
    && chown -R astra /app
USER astra

EXPOSE 8000

# Hosts set $PORT. --proxy-headers makes rate limits and the audit log see
# the visitor's address instead of the host's proxy.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
