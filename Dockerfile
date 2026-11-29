# OpenDPDP reference receiver (v0.1 draft). Development and testing only.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OPENDPDP_PUBLIC_BASE_URL=http://localhost:8080

WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY opendpdp_receiver ./opendpdp_receiver
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 app
USER app

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"
CMD ["uvicorn", "opendpdp_receiver.app:app", "--host", "0.0.0.0", "--port", "8080"]
