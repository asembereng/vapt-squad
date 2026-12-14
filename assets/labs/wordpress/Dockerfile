# syntax=docker/dockerfile:1.7
# vapt-squad lab image for a WordPress plugin, theme or site: stock WordPress with the target's code installed,
# wp-cli for seeding, Apache on port 8000 as www-data (no root, no capabilities). The database is a separate lab
# MariaDB container. Built by scripts/lab.py from a filtered copy of the target.

FROM wordpress:cli-php8.3@sha256:ce858a4116effc45127173590cca21f7440fb9ec226e42f7e4056da25a64d4f2 AS cli

FROM wordpress:6-php8.3-apache@sha256:5d2c212561c4b5442ebc4d98933a9cbadcf3dee8888ed3fd9ed44667c27cc905
ARG APP_DIR=.
ARG WP_KIND=plugin
ARG WP_SLUG=app
LABEL io.vapt-squad.lab="wordpress"
COPY --from=cli /usr/local/bin/wp /usr/local/bin/wp
COPY . /tmp/src
RUN set -e; src="/tmp/src/${APP_DIR}"; wc=/usr/src/wordpress/wp-content; \
    case "${WP_KIND}" in \
      plugin) mkdir -p "$wc/plugins/${WP_SLUG}" && cp -a "$src/." "$wc/plugins/${WP_SLUG}/" && rm -rf "$wc/plugins/${WP_SLUG}/.vapt-lab" ;; \
      theme)  mkdir -p "$wc/themes/${WP_SLUG}" && cp -a "$src/." "$wc/themes/${WP_SLUG}/" && rm -rf "$wc/themes/${WP_SLUG}/.vapt-lab" ;; \
      site)   for d in plugins themes mu-plugins; do \
                if [ -d "$src/wp-content/$d" ]; then mkdir -p "$wc/$d" && cp -a "$src/wp-content/$d/." "$wc/$d/"; fi; done ;; \
      *) echo "unknown WP_KIND ${WP_KIND}"; exit 1 ;; \
    esac; \
    cp -a /tmp/src/.vapt-lab /opt/vapt-lab; rm -rf /tmp/src; chown -R www-data:www-data "$wc"; \
    sed -i 's/^Listen 80$/Listen 8000/' /etc/apache2/ports.conf; \
    sed -i 's/<VirtualHost \*:80>/<VirtualHost *:8000>/' /etc/apache2/sites-available/000-default.conf
# local environment type: allows application passwords over plain HTTP; no outbound calls, no cron, no updates
ENV WP_KIND=${WP_KIND} WP_SLUG=${WP_SLUG} \
    WORDPRESS_CONFIG_EXTRA="define('WP_ENVIRONMENT_TYPE','local'); define('DISABLE_WP_CRON',true); define('AUTOMATIC_UPDATER_DISABLED',true); define('WP_HTTP_BLOCK_EXTERNAL',true); define('WP_HOME','http://lab-app:8000'); define('WP_SITEURL','http://lab-app:8000');"
USER www-data
