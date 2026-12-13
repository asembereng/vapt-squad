# syntax=docker/dockerfile:1.7
# vapt-squad lab image for a Django project: a throwaway copy of the app with synthetic settings.
# Built by scripts/lab.py from a filtered copy of the target (no .git, .env, keys or virtualenvs).
# Dependencies are installed at build time, with network; the running lab has none.

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS deps
ARG APP_DIR=.
RUN apt-get update && apt-get install -y --no-install-recommends gcc pkg-config libpq-dev default-libmysqlclient-dev \
 && rm -rf /var/lib/apt/lists/*
COPY . /src
RUN python -m venv /venv && . /venv/bin/activate && pip install --no-cache-dir --upgrade pip wheel \
 && cd /src \
 && for f in requirements.txt requirements/base.txt requirements/production.txt requirements/prod.txt; do \
      [ -f "$f" ] && pip install --no-cache-dir -r "$f" && break; done; \
    if [ ! -f requirements.txt ] && [ -f pyproject.toml ]; then pip install --no-cache-dir . || true; fi; \
    python -c "import django" || pip install --no-cache-dir django

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ARG APP_DIR=.
ARG BASE_SETTINGS
LABEL io.vapt-squad.lab="django"
RUN apt-get update && apt-get install -y --no-install-recommends libpq5 libmariadb3 curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --home-dir /home/app --shell /usr/sbin/nologin app \
 && mkdir -p /data && chown app /data
COPY --from=deps /venv /venv
COPY --chown=app . /app
COPY .vapt-lab/vapt_lab_settings.py .vapt-lab/seed.py .vapt-lab/entrypoint.sh /opt/vapt-lab/
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    VAPT_LAB_BASE_SETTINGS=${BASE_SETTINGS} DJANGO_SETTINGS_MODULE=vapt_lab_settings \
    PYTHONPATH=/opt/vapt-lab:/app/${APP_DIR} VAPT_LAB_APP_DIR=/app/${APP_DIR}
USER 10001
WORKDIR /app/${APP_DIR}
EXPOSE 8000
ENTRYPOINT ["sh", "/opt/vapt-lab/entrypoint.sh"]
