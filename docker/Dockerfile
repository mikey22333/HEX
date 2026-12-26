# HEX — agent, dashboard and lab services.
#
#   docker compose up --build hex          # dashboard + in-process lab on :8000
#   docker compose up --build lab-web lab-netd lab-cloud
#   docker compose --profile localstack up localstack
#
# The lab services are deliberately vulnerable. They publish to 127.0.0.1 only.

FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY hex ./hex
RUN pip install --no-cache-dir .

RUN useradd --create-home --uid 10001 hex && mkdir -p /data && chown -R hex /data
USER hex

ENV HEX_DB=/data/hex.db
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2).status == 200 else 1)"

CMD ["hex", "serve", "--host", "0.0.0.0", "--port", "8000", "--db", "/data/hex.db"]
