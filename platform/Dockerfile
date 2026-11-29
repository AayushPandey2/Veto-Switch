FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY platform/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY pyproject.toml README.md /app/
COPY shared /app/shared
COPY agent_core /app/agent_core
COPY remediation /app/remediation
COPY config /app/config

RUN pip install --no-cache-dir ".[platform]"

COPY platform/demo_app /app/demo_app
COPY platform/backend /app/backend

RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid appuser --create-home appuser \
    && mkdir -p /app/artifacts \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 5000 8000
