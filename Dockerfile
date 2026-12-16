FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WATCHTOWER_DATA_DIR=/app/data

RUN apt-get update && apt-get install -y --no-install-recommends iproute2 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server/ ./server/
COPY agent/ ./agent/

EXPOSE 8092
CMD ["uvicorn", "app:app", "--app-dir", "/app/server", "--host", "0.0.0.0", "--port", "8092"]
