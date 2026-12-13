# syntax=docker/dockerfile:1.7
# vapt-squad toolbox (slim): every scanner the technology packs need, in one locked-down image.
# Every base image is pinned by digest and every Python package by hash. Rebuild with:
#   python scripts/toolbox.py build        (local)   ·   .github/workflows/toolbox.yml   (release, signed)
# Licences of the bundled tools: THIRD_PARTY_NOTICES.md (also inside the image). Semgrep registry rules are not bundled.

ARG DEBIAN_IMAGE=debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# ---- Go tools (static binaries) and the Go toolchain govulncheck/gosec need at run time
FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS go
ARG TARGETARCH
ARG GOVULNCHECK_VERSION=v1.11.0
# gosec: the publisher's release binary, checked against its published SHA-256 (building it pulls hundreds of modules)
ARG GOSEC_VERSION=2.30.0
ARG GOSEC_SHA256_amd64=3fcce2c4e802ff4169217874602a7df355e9a37bcb6ffaa34b08f3d5f336cdfb
ARG GOSEC_SHA256_arm64=0867994920453070a5d6a713e35921a3058473e5c3bf777fdd5a2d6f95313fda
ENV CGO_ENABLED=0 GOBIN=/out GOFLAGS=-trimpath
RUN go install golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION} \
 && eval "sha=\$GOSEC_SHA256_${TARGETARCH}" && test -n "$sha" \
 && curl -fsSL --retry 3 -o /tmp/gosec.tgz \
      "https://github.com/securego/gosec/releases/download/v${GOSEC_VERSION}/gosec_${GOSEC_VERSION}_linux_${TARGETARCH}.tar.gz" \
 && echo "$sha  /tmp/gosec.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gosec.tgz -C /out gosec && /out/gosec -version

# ---- cargo-audit (reads Cargo.lock; no Rust toolchain needed at run time)
FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS rust
ARG CARGO_AUDIT_VERSION=0.23.0
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev \
 && cargo install --locked cargo-audit --version ${CARGO_AUDIT_VERSION} --root /out

# ---- single-binary scanners from their publishers' images
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
FROM ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde AS osv
FROM hadolint/hadolint:v2.16.1-debian@sha256:951bcea0b2477d88ccee6bb87c5b089a2f7820e47a0690ad57ba3e1595124d90 AS hadolint

# ---- final image (slim)
FROM ${DEBIAN_IMAGE} AS slim
ARG VAPT_VERSION=dev
ARG VAPT_PROTOCOL=1
LABEL org.opencontainers.image.title="vapt-squad toolbox (slim)" \
      org.opencontainers.image.description="Security scanners for the vapt-squad skill, run with the target read-only" \
      org.opencontainers.image.source="https://github.com/asembereng/vapt-squad" \
      org.opencontainers.image.version="${VAPT_VERSION}" \
      org.opencontainers.image.documentation="https://github.com/asembereng/vapt-squad/blob/main/assets/toolbox/THIRD_PARTY_NOTICES.md" \
      io.vapt-squad.protocol="${VAPT_PROTOCOL}" \
      io.vapt-squad.source="release"

ENV DEBIAN_FRONTEND=noninteractive \
    PATH=/opt/tools/bin:/opt/checkov/bin:/opt/php/vendor/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 \
    XDG_CACHE_HOME=/cache TRIVY_CACHE_DIR=/cache/trivy GOMODCACHE=/cache/go/mod GOCACHE=/cache/go/build \
    GOTOOLCHAIN=local CGO_ENABLED=0 HOME=/tmp/home

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git jq curl unzip tini \
      python3 python3-venv \
      nodejs npm \
      php-cli php-xml php-mbstring composer \
 && rm -rf /var/lib/apt/lists/*

# Python tools in two virtual environments (Checkov's dependencies conflict with Semgrep's), installed from hashed pins
COPY tools.txt checkov.txt /tmp/pins/
RUN python3 -m venv /opt/tools && /opt/tools/bin/pip install --no-cache-dir --require-hashes -r /tmp/pins/tools.txt \
 && python3 -m venv /opt/checkov && /opt/checkov/bin/pip install --no-cache-dir --require-hashes -r /tmp/pins/checkov.txt \
 && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov \
 && rm -rf /tmp/pins

# PHP_CodeSniffer + WordPress Coding Standards from a locked composer file
COPY php/composer.json php/composer.lock /opt/php/
RUN cd /opt/php && COMPOSER_HOME=/tmp/composer composer install --no-dev --no-interaction --no-progress --prefer-dist \
 && rm -rf /tmp/composer && phpcs -i

COPY --from=go /usr/local/go /usr/local/go
COPY --from=go /out/gosec /out/govulncheck /usr/local/bin/
COPY --from=rust /out/bin/cargo-audit /usr/local/bin/
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/
COPY --from=osv /osv-scanner /usr/local/bin/
COPY --from=hadolint /usr/bin/hadolint /usr/local/bin/

COPY THIRD_PARTY_NOTICES.md /usr/share/doc/vapt-squad-toolbox/THIRD_PARTY_NOTICES.md

# Writable cache (named volume), workspace mount point, and the unprivileged default user.
# At run time toolbox.py passes your own user ID with --user (Docker) or --userns=keep-id (Podman).
RUN mkdir -m 1777 /cache /ws \
 && useradd --uid 10001 --create-home --home-dir /home/vapt --shell /bin/bash vapt \
 && for t in semgrep bandit pip-audit checkov gitleaks trivy osv-scanner hadolint gosec govulncheck cargo-audit go npm composer phpcs jq git; do \
      command -v "$t" >/dev/null || { echo "missing: $t"; exit 1; }; done

USER 10001
WORKDIR /ws
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["bash"]

# ---- browser variant: slim + headless Chromium (Debian package) and Playwright, for logged-in proof in web pages
FROM slim AS browser
USER root
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-liberation fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
COPY browser.txt /tmp/pins/
RUN python3 -m venv /opt/browser && /opt/browser/bin/pip install --no-cache-dir --require-hashes -r /tmp/pins/browser.txt \
 && rm -rf /tmp/pins
COPY browser/vapt_browser.py /opt/vapt/vapt_browser.py
COPY browser/vapt-browse /usr/local/bin/vapt-browse
ENV PATH=/opt/browser/bin:$PATH PYTHONPATH=/opt/vapt CHROMIUM_PATH=/usr/bin/chromium PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
LABEL org.opencontainers.image.title="vapt-squad toolbox (browser)" io.vapt-squad.variant="browser"
RUN chromium --version && python3 -c "import playwright, vapt_browser"
USER 10001
