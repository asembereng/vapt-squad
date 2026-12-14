#!/bin/sh
# vapt-squad WordPress lab seed: installs WordPress, activates the target, then creates the lab accounts (one per
# role) with application passwords and one private canary post each. Prints VAPT_LAB_RESULT=<json>.
set -e
cd /var/www/html
i=0
while [ ! -f wp-config.php ] && [ $i -lt 60 ]; do sleep 1; i=$((i + 1)); done
if ! wp core is-installed >/dev/null 2>&1; then
  wp core install --url="http://lab-app:8000" --title="vapt-squad lab" --admin_user="vapt-lab-installer" \
    --admin_password="$(php -r 'echo bin2hex(random_bytes(16));')" --admin_email="installer@lab.invalid" \
    --skip-email >/dev/null
fi
NOTE=""
case "$WP_KIND" in
  plugin) wp plugin activate "$WP_SLUG" >/dev/null 2>&1 || NOTE="the plugin $WP_SLUG did not activate: check lab.py logs" ;;
  theme)  wp theme activate "$WP_SLUG" >/dev/null 2>&1 || NOTE="the theme $WP_SLUG did not activate: check lab.py logs" ;;
  site)   wp plugin activate --all >/dev/null 2>&1 || NOTE="some plugins did not activate: check lab.py logs" ;;
esac
VAPT_LAB_NOTE="$NOTE" wp eval-file /opt/vapt-lab/seed.php
