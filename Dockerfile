FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY knowledge_service ./knowledge_service

RUN pip install --no-cache-dir . && \
    groupadd -g 10006 knowledge && \
    useradd -u 10006 -g 10006 -m -s /usr/sbin/nologin knowledge && \
    mkdir -p /var/lib/knowledge-service && \
    chown 10006:10006 /var/lib/knowledge-service

USER 10006:10006
EXPOSE 4185
ENTRYPOINT ["knowledge-service"]
CMD ["serve", "--transport", "http", "--host", "0.0.0.0", "--port", "4185"]
