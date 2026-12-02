FROM python:3.12-slim

WORKDIR /app

# Системные зависимости для сборки cryptography и работы netem/tc
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libssl-dev iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY src /app/src
COPY scripts /app/scripts

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app/src

# По умолчанию — запуск узла; параметры передаются через docker run args
ENTRYPOINT ["python", "-m", "scripts.docker_node"]