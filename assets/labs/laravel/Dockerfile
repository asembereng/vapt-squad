# syntax=docker/dockerfile:1.7
# vapt-squad lab image for a Laravel project: a throwaway copy of the app with a synthetic .env.
# Built by scripts/lab.py from a filtered copy of the target (no .git, .env, keys, vendor or node_modules).
# Dependencies are installed at build time, with network; the running lab has none.

FROM composer:2.11.3@sha256:7300b1d7254fa3d1db0d6b30f006f7898fc768f28db6720607cb66e59566032f AS vendor
ARG APP_DIR=.
COPY . /src
WORKDIR /src/${APP_DIR}
# The lab installs exactly what the project asks for, vulnerable versions included (they are findings, not
# reasons to refuse): turn off Composer's blocking of packages with security advisories for this build only.
RUN composer install --no-interaction --no-progress --prefer-dist --no-scripts --ignore-platform-reqs --no-security-blocking

FROM php:8.4-cli-trixie@sha256:150f2510d8d74a01a9dffa2fcaf1ec59050b9b8d6cf5c29ffa32b668f4fa0f01
ARG APP_DIR=.
LABEL io.vapt-squad.lab="laravel"
RUN apt-get update && apt-get install -y --no-install-recommends libzip-dev libicu-dev libpng-dev libjpeg-dev curl unzip \
 && docker-php-ext-configure gd --with-jpeg \
 && docker-php-ext-install -j"$(nproc)" bcmath intl zip pcntl gd \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --home-dir /home/app --shell /usr/sbin/nologin app \
 && mkdir -p /data && chown app /data
COPY --from=vendor --chown=app /src /app
COPY .vapt-lab/lab.env .vapt-lab/seed.php .vapt-lab/entrypoint.sh /opt/vapt-lab/
WORKDIR /app/${APP_DIR}
RUN cp /opt/vapt-lab/lab.env .env \
 && mkdir -p bootstrap/cache public && rm -rf storage && ln -s /data/storage storage \
 && mkdir -p /data/storage && chown -R app /data bootstrap/cache public .env \
 && su app -s /bin/sh -c "php artisan key:generate --force --no-interaction && php artisan package:discover --ansi || true" \
 && rm -rf /data/storage
ENV VAPT_LAB_APP_DIR=/app/${APP_DIR} PHP_CLI_SERVER_WORKERS=4
USER 10001
EXPOSE 8000
ENTRYPOINT ["sh", "/opt/vapt-lab/entrypoint.sh"]
