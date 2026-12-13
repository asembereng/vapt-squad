# syntax=docker/dockerfile:1.7
# vapt-squad lab image for a Go app: a throwaway copy of the compiled server.
# Built by scripts/lab.py from a filtered copy of the target (no .git, .env files, keys or dependency folders).
# Dependencies are installed at build time, with network; the running lab has none.

FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
ARG APP_DIR=.
ARG GO_MAIN=.
COPY . /src
WORKDIR /src/${APP_DIR}
ENV GOTOOLCHAIN=local GOFLAGS=-mod=mod
RUN go build -trimpath -o /out/app "./${GO_MAIN}"

FROM debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG APP_DIR=.
LABEL io.vapt-squad.lab="go"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --home-dir /home/app --shell /usr/sbin/nologin app && mkdir -p /data && chown app /data
COPY --from=build /out/app /usr/local/bin/app
COPY --chown=app . /app
COPY .vapt-lab/entrypoint.sh /opt/vapt-lab/
ENV VAPT_LAB_APP_DIR=/app/${APP_DIR}
USER 10001
WORKDIR /app/${APP_DIR}
ENTRYPOINT ["sh", "/opt/vapt-lab/entrypoint.sh"]
