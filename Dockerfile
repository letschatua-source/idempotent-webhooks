FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEBHOOK_GUARD_DB_PATH=/tmp/webhook_guard.db

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY tests ./tests

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ".[dev]"

RUN pytest -v

EXPOSE 8000

ENTRYPOINT ["webhook-guard"]
CMD ["demo"]
