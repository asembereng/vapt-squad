# syntax=docker/dockerfile:1.7
# vapt-squad lab image for a FastAPI or Flask app: a throwaway copy served by uvicorn or gunicorn.
# Built by scripts/lab.py from a filtered copy of the target (no .git, .env files, keys or dependency folders).
# Dependencies are installed at build time, with network; the running lab has none.

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS deps
ARG APP_DIR=.
ARG PY_SERVER=uvicorn
RUN apt-get update && apt-get install -y --no-install-recommends gcc pkg-config libpq-dev default-libmysqlclient-dev \
 && rm -rf /var/lib/apt/lists/*
COPY . /src
RUN python -m venv /venv && . /venv/bin/activate && pip install --no-cache-dir --upgrade pip wheel \
 && cd /src/${APP_DIR} \
 && if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; \
    elif [ -f pyproject.toml ]; then pip install --no-cache-dir . || true; fi; \
    python -c "import ${PY_SERVER}" 2>/dev/null || pip install --no-cache-dir "${PY_SERVER}"

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ARG APP_DIR=.
ARG APP_MODULE
ARG PY_SERVER=uvicorn
LABEL io.vapt-squad.lab="python"
RUN apt-get update && apt-get install -y --no-install-recommends libpq5 libmariadb3 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --home-dir /home/app --shell /usr/sbin/nologin app && mkdir -p /data && chown app /data
COPY --from=deps /venv /venv
COPY --chown=app . /app
COPY .vapt-lab/entrypoint.sh /opt/vapt-lab/
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 VAPT_LAB_APP_DIR=/app/${APP_DIR} \
    VAPT_LAB_APP_MODULE=${APP_MODULE} VAPT_LAB_PY_SERVER=${PY_SERVER}
USER 10001
WORKDIR /app/${APP_DIR}
ENTRYPOINT ["sh", "/opt/vapt-lab/entrypoint.sh"]
