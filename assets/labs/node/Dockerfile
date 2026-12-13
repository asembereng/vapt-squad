# syntax=docker/dockerfile:1.7
# vapt-squad lab image for a Node.js app: a throwaway copy that runs the project's own start command.
# Built by scripts/lab.py from a filtered copy of the target (no .git, .env files, keys or dependency folders).
# Dependencies are installed at build time, with network; the running lab has none.

FROM node:22-trixie-slim@sha256:8aab0e10f343ab58893adc2250a47ec2bd1d3bf0d255e2d971a3045abbaea4e1 AS build
ARG APP_DIR=.
COPY . /src
WORKDIR /src/${APP_DIR}
RUN corepack enable 2>/dev/null || true; \
    if [ -f pnpm-lock.yaml ]; then pnpm install --frozen-lockfile; \
    elif [ -f yarn.lock ]; then yarn install --frozen-lockfile || yarn install; \
    elif [ -f package-lock.json ]; then npm ci --no-audit --no-fund; \
    else npm install --no-audit --no-fund; fi; \
    if node -e "process.exit((require('./package.json').scripts||{}).build?0:1)"; then npm run build; fi

FROM node:22-trixie-slim@sha256:8aab0e10f343ab58893adc2250a47ec2bd1d3bf0d255e2d971a3045abbaea4e1
ARG APP_DIR=.
LABEL io.vapt-squad.lab="node"
RUN useradd --uid 10001 --create-home --home-dir /home/app --shell /usr/sbin/nologin app && mkdir -p /data && chown app /data
COPY --from=build --chown=app /src /app
COPY .vapt-lab/entrypoint.sh /opt/vapt-lab/
ENV NODE_ENV=production VAPT_LAB_APP_DIR=/app/${APP_DIR}
USER 10001
WORKDIR /app/${APP_DIR}
ENTRYPOINT ["sh", "/opt/vapt-lab/entrypoint.sh"]
