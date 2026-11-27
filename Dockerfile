# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Builder — Build isolated AgentSeal wheel artifact
# ==============================================================================
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml setup.py MANIFEST.in README.md LICENSE ./
COPY agentseal ./agentseal
COPY spec ./spec

RUN pip wheel --wheel-dir /wheels "cryptography>=41.0.0" \
    && pip wheel --no-deps --wheel-dir /wheels .

# ==============================================================================
# Stage 2: Runtime — Hardened non-root VAA v1.0 HTTP Attestation Server
# ==============================================================================
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="AgentSeal VAA v1.0 HTTP Attestation Server" \
      org.opencontainers.image.description="Out-of-process Verifiable Agent Attestation (VAA v1.0) CA, PEP, and RFC 9162 Merkle Transparency Log service" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10001 agentseal \
    && useradd --system --uid 10001 --gid 10001 \
       --home-dir /var/lib/agentseal --no-create-home --shell /usr/sbin/nologin agentseal \
    && install -d -m 0750 -o 10001 -g 10001 /var/lib/agentseal

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels /wheels/agentseal-*.whl \
    && rm -rf /wheels

WORKDIR /var/lib/agentseal
VOLUME ["/var/lib/agentseal"]

USER 10001:10001

EXPOSE 8440

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import json, sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8440/v1/health', timeout=3); body = json.loads(r.read().decode('utf-8')); sys.exit(0 if r.status == 200 and body.get('status') == 'ok' else 1)"]

ENTRYPOINT ["agentseal", "serve", "--host", "0.0.0.0", "--port", "8440", "--log-path", "/var/lib/agentseal/audit.vaa_log.jsonl"]
CMD ["--trust-domain", "agentseal.local"]
