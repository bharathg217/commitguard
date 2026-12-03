FROM python:3.12-slim

RUN useradd --create-home --uid 10001 app
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && mkdir -p /data && chown app /data

USER app
ENV COMMITGUARD_TRANSPORT=streamable-http \
    COMMITGUARD_DB=/data/commitguard.db \
    COMMITGUARD_RUNLOG=/data/runlog.jsonl \
    PORT=8080
EXPOSE 8080
CMD ["commitguard-server"]
