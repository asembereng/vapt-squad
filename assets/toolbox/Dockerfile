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

# ---- sealed variant: browser + the agent CLIs (Claude Code, Codex) and the AI-key proxy, for --sandbox sealed
FROM browser AS sealed
USER root
COPY agents/package.json agents/package-lock.json /opt/agents/
RUN cd /opt/agents && npm ci --omit=dev --no-audit --no-fund \
 && rm -rf /opt/agents/node_modules/@anthropic-ai/claude-code-linux-*-musl \
 && ln -s /opt/agents/node_modules/.bin/claude /usr/local/bin/claude \
 && ln -s /opt/agents/node_modules/.bin/codex /usr/local/bin/codex \
 && mkdir -m 1777 /home/agent
COPY sealed/key_proxy.py /opt/vapt/key_proxy.py
COPY sealed/vapt-seal-agent /usr/local/bin/vapt-seal-agent
ENV DISABLE_AUTOUPDATER=1 DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    VAPT_IN_TOOLBOX=1
LABEL org.opencontainers.image.title="vapt-squad toolbox (sealed)" io.vapt-squad.variant="sealed"
RUN claude --version && codex --version && python3 -c "import ast; ast.parse(open('/opt/vapt/key_proxy.py').read())"
USER 10001

# ---- full variant: slim + CodeQL (licence-gated), .NET SDK, Java with OWASP Dependency-Check, cargo and cargo-deny
FROM mcr.microsoft.com/dotnet/sdk:9.0@sha256:1dfdb27e9c2c345cb598925ccf6b13719ecfebea8467bd4745c23a3c108cdf84 AS dotnet
FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b AS jre
FROM slim AS full
ARG TARGETARCH
ARG CODEQL_VERSION=2.27.6
ARG CODEQL_SHA256_amd64=ebdb5704296af9751b378a03b24fe1f7ede5727455905bb64a9a82939beb1b4b
ARG CODEQL_SHA256_arm64=4d8da37ad4fc6527c95133c4097353cdc36d59c890be161d8c9efaa8c7381e91
ARG DEPCHECK_VERSION=12.1.0
ARG DEPCHECK_SHA256=0e5ba6ae58e753d5841048c6c8e495dbc4c7a4ea921a2b14daeac65195700532
ARG CARGO_DENY_VERSION=0.22.3
ARG CARGO_DENY_SHA256_amd64=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
ARG CARGO_DENY_SHA256_arm64=7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d
USER root
COPY --from=dotnet /usr/share/dotnet /usr/share/dotnet
COPY --from=jre /opt/java/openjdk /opt/java/openjdk
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
RUN apt-get update && apt-get install -y --no-install-recommends zstd unzip libicu76 \
 && rm -rf /var/lib/apt/lists/* \
 && case "${TARGETARCH}" in amd64) cq=linux64; cd=x86_64; cqs=${CODEQL_SHA256_amd64}; cds=${CARGO_DENY_SHA256_amd64} ;; \
      arm64) cq=linux-arm64; cd=aarch64; cqs=${CODEQL_SHA256_arm64}; cds=${CARGO_DENY_SHA256_arm64} ;; \
      *) echo "unsupported arch ${TARGETARCH}"; exit 1 ;; esac \
 && curl -fsSL --retry 5 -o /tmp/codeql.tar.zst \
      "https://github.com/github/codeql-action/releases/download/codeql-bundle-v${CODEQL_VERSION}/codeql-bundle-${cq}.tar.zst" \
 && echo "${cqs}  /tmp/codeql.tar.zst" | sha256sum -c - \
 && tar --zstd -xf /tmp/codeql.tar.zst -C /opt && rm /tmp/codeql.tar.zst \
 && curl -fsSL --retry 5 -o /tmp/dc.zip \
      "https://github.com/jeremylong/DependencyCheck/releases/download/v${DEPCHECK_VERSION}/dependency-check-${DEPCHECK_VERSION}-release.zip" \
 && echo "${DEPCHECK_SHA256}  /tmp/dc.zip" | sha256sum -c - \
 && unzip -q /tmp/dc.zip -d /opt && rm /tmp/dc.zip \
 && curl -fsSL --retry 5 -o /tmp/deny.tgz \
      "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/cargo-deny-${CARGO_DENY_VERSION}-${cd}-unknown-linux-musl.tar.gz" \
 && echo "${cds}  /tmp/deny.tgz" | sha256sum -c - \
 && tar -xzf /tmp/deny.tgz -C /tmp && mv /tmp/cargo-deny-*/cargo-deny /usr/local/bin/ && rm -rf /tmp/deny.tgz /tmp/cargo-deny-* \
 && ln -s /usr/share/dotnet/dotnet /usr/local/bin/dotnet \
 && ln -s /opt/dependency-check/bin/dependency-check.sh /usr/local/bin/dependency-check
# CodeQL's licence allows it only for open-source code and academic research (or with a GitHub Code Security
# licence), so the bundled copy runs only when the person sets VAPT_ENABLE_CODEQL=1 to say their use is covered.
COPY full/codeql-gate /usr/local/bin/codeql
ENV JAVA_HOME=/opt/java/openjdk DOTNET_ROOT=/usr/share/dotnet DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 \
    DOTNET_CLI_HOME=/tmp/dotnet NUGET_PACKAGES=/cache/nuget RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/cache/cargo \
    PATH=/usr/local/cargo/bin:/opt/java/openjdk/bin:$PATH
LABEL org.opencontainers.image.title="vapt-squad toolbox (full)" io.vapt-squad.variant="full"
RUN chmod 0755 /usr/local/bin/codeql \
 && for t in java dotnet cargo cargo-deny dependency-check; do command -v $t >/dev/null || { echo "missing $t"; exit 1; }; done \
 && VAPT_ENABLE_CODEQL=1 codeql version --format=terse \
 && cargo --version && dotnet --version && dependency-check --version
USER 10001
