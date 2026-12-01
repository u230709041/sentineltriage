FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install . && useradd --create-home --uid 10001 triage
USER triage
WORKDIR /home/triage

EXPOSE 8100
# Inside the container the dashboard must listen on all interfaces so Docker can forward the port.
# Publish it only on the host's loopback:  docker run -p 127.0.0.1:8100:8100 sentineltriage
CMD ["triage", "demo", "--host", "0.0.0.0", "--port", "8100"]
