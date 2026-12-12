# syntax=docker/dockerfile:1
#
# CommitGuard container image.
#  - Two stages: the wheel is built in one, the runtime image has no build tools.
#  - Every dependency is installed from hash-locked files (requirements.lock, build-requirements.lock),
#    so a tampered or swapped package on PyPI fails the build instead of shipping.
#  - Runs as an unprivileged user with a read-only-friendly layout (only /data is writable).
#  - CI resolves the base image to an exact digest and passes it as PYTHON_IMAGE=...@sha256:..., so every
#    published image records exactly which base it was built on.
ARG PYTHON_IMAGE=python:3.12-slim-trixie

# checkov:skip=CKV_DOCKER_7: the tag comes from PYTHON_IMAGE, which CI sets to an exact @sha256 digest
# hadolint ignore=DL3006
FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY build-requirements.lock requirements.lock ./
RUN pip install --no-cache-dir --require-hashes --no-deps -r build-requirements.lock
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps --no-build-isolation --wheel-dir /dist .

# checkov:skip=CKV_DOCKER_7: same pinned PYTHON_IMAGE as above
# hadolint ignore=DL3006
FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="commitguard" \
      org.opencontainers.image.description="Issue-tracker MCP server where agents propose and humans approve" \
      org.opencontainers.image.source="https://github.com/bharathg217/commitguard" \
      org.opencontainers.image.licenses="MIT" \
      io.modelcontextprotocol.server.name="io.github.bharathg217/commitguard"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
# Apply Debian security fixes released since the base image was built (Trivy gates on these).
# SECURITY_REFRESH makes this layer rebuild: CI passes today's date (at least daily), a release passes its
# run id (always fresh). Without it the build cache replays the first day's upgrade forever, and Debian
# fixes released later never reach the image.
ARG SECURITY_REFRESH=unset
# openssh-client is unpinned on purpose: this layer exists to take Debian's latest security fixes,
# and an exact version pin would break the build at the next Debian point release.
# hadolint ignore=DL3008
RUN echo "Debian security updates, refresh ${SECURITY_REFRESH}" \
    && apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends openssh-client \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin app && mkdir -p /data && chown app:app /data
# Install the locked dependencies and the wheel, then remove pip itself: it isn't needed at runtime,
# so it's one less thing to patch or abuse inside the container.
COPY --from=build /src/requirements.lock /tmp/requirements.lock
COPY --from=build /dist/ /tmp/dist/
RUN pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements.lock \
    && pip install --no-cache-dir --no-deps /tmp/dist/*.whl \
    && rm -rf /tmp/dist /tmp/requirements.lock \
    && python -m pip uninstall -y pip

USER 10001
WORKDIR /data
ENV COMMITGUARD_TRANSPORT=streamable-http \
    COMMITGUARD_SEED_DEMO=0 \
    COMMITGUARD_DB=/data/commitguard.db \
    COMMITGUARD_RUNLOG=- \
    HOST=0.0.0.0 \
    PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8080')+'/healthz',timeout=2)"]
CMD ["commitguard-server"]
