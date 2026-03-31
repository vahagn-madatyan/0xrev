# ── Force amd64: capa & floss only ship x86_64 Linux binaries ──
FROM --platform=linux/amd64 python:3.12-slim AS base

# Avoid interactive prompts
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy

# System deps for LIEF, yara, and downloading tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    unzip \
    git \
    && rm -rf /var/lib/apt/lists/*

# ── Install uv ──
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

# ── Install capa (Mandiant capability detection) ──
ARG CAPA_VERSION=7.3.0
RUN curl -sSL "https://github.com/mandiant/capa/releases/download/v${CAPA_VERSION}/capa-v${CAPA_VERSION}-linux.zip" \
        -o /tmp/capa.zip && \
    unzip -o /tmp/capa.zip -d /usr/local/bin/ && \
    chmod +x /usr/local/bin/capa && \
    rm /tmp/capa.zip && \
    echo "capa $(capa --version)" || echo "WARN: capa download failed, will skip capa in triage"

# ── Download capa rules (must match major version) ──
RUN mkdir -p /opt/capa-rules && \
    curl -sSL "https://github.com/mandiant/capa-rules/archive/refs/tags/v${CAPA_VERSION}.tar.gz" \
        -o /tmp/capa-rules.tar.gz && \
    tar -xzf /tmp/capa-rules.tar.gz -C /opt/capa-rules --strip-components=1 && \
    echo "Fetched capa rules v${CAPA_VERSION}: $(find /opt/capa-rules -name '*.yml' | wc -l) rule files" && \
    rm /tmp/capa-rules.tar.gz || echo "WARN: capa rules download failed"

# ── Install floss (FLARE Obfuscated String Solver) ──
ARG FLOSS_VERSION=3.1.1
RUN curl -sSL "https://github.com/mandiant/flare-floss/releases/download/v${FLOSS_VERSION}/floss-v${FLOSS_VERSION}-linux.zip" \
        -o /tmp/floss.zip && \
    unzip -o /tmp/floss.zip -d /usr/local/bin/ && \
    chmod +x /usr/local/bin/floss && \
    rm /tmp/floss.zip && \
    echo "floss $(floss --version)" || echo "WARN: floss download failed, will use basic string extraction"

WORKDIR /app

# ── Copy project files and install ──
COPY pyproject.toml uv.lock .python-version README.md ./
COPY src/ src/
COPY tests/ tests/
COPY rules/ rules/
COPY docker/ docker/

# Sync all deps including analysis + dev
RUN uv sync --all-extras --no-dev || uv sync --all-extras

# ── Fetch community YARA rules into a SEPARATE location ──
# We store them in /opt/yara-community so host volume mounts on /app/rules
# don't overwrite them. The entrypoint script merges them at runtime.
RUN mkdir -p /opt/yara-community && \
    git clone --depth 1 https://github.com/Yara-Rules/rules.git /tmp/yara-community && \
    cp /tmp/yara-community/malware/*.yar /opt/yara-community/ && \
    echo "Fetched $(ls /opt/yara-community/*.yar | wc -l) community YARA rules" && \
    rm -rf /tmp/yara-community || echo "WARN: community YARA rules fetch failed"

# ── Entrypoint script: merge community rules then exec ──
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
CMD ["uv", "run", "0xrev", "--help"]
