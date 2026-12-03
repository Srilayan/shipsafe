FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    SECURESHIP_DB_PATH=/tmp/secureship.db

WORKDIR /app

# Install git so public Git repository URL scanning works in the cloud container
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

COPY run.py ./
COPY backend ./backend
COPY frontend ./frontend

RUN useradd -m -u 10001 appuser && chown -R appuser:appuser /app
USER 10001

EXPOSE 8000

CMD ["python", "run.py"]
