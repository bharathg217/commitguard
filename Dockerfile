FROM python:3.12-slim-bookworm

RUN useradd --create-home --uid 10001 app
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && mkdir -p /data && chown app /data

USER app
ENV COMMITGUARD_TRANSPORT=streamable-http \
    COMMITGUARD_SEED_DEMO=0 \
    COMMITGUARD_DB=/data/commitguard.db \
    COMMITGUARD_RUNLOG=/data/runlog.jsonl \
    PORT=8080
EXPOSE 8080
CMD ["commitguard-server"]
