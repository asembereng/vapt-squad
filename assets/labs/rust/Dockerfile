# syntax=docker/dockerfile:1.7
# vapt-squad lab image for a Rust app: a throwaway copy of the release build.
# Built by scripts/lab.py from a filtered copy of the target (no .git, .env files, keys or dependency folders).
# Dependencies are installed at build time, with network; the running lab has none.

FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
ARG APP_DIR=.
ARG BIN_NAME
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY . /src
WORKDIR /src/${APP_DIR}
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --bin "${BIN_NAME}" \
 && mkdir -p /out && cp "target/release/${BIN_NAME}" /out/app

FROM debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG APP_DIR=.
LABEL io.vapt-squad.lab="rust"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3t64 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --home-dir /home/app --shell /usr/sbin/nologin app && mkdir -p /data && chown app /data
COPY --from=build /out/app /usr/local/bin/app
COPY --chown=app . /app
COPY .vapt-lab/entrypoint.sh /opt/vapt-lab/
ENV VAPT_LAB_APP_DIR=/app/${APP_DIR}
USER 10001
WORKDIR /app/${APP_DIR}
ENTRYPOINT ["sh", "/opt/vapt-lab/entrypoint.sh"]
