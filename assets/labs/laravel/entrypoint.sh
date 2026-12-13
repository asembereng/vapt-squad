#!/bin/sh
# Start the lab copy: writable storage in /data, SQLite database, migrations, serve on port 8000.
set -e
cd "$VAPT_LAB_APP_DIR"
mkdir -p /data/storage/framework/cache/data /data/storage/framework/sessions /data/storage/framework/views \
         /data/storage/logs /data/storage/app/public
touch /data/database.sqlite
php artisan migrate --force --no-interaction
if [ -n "$VAPT_LAB_PREPARE" ]; then sh -c "$VAPT_LAB_PREPARE"; fi
if [ -n "$VAPT_LAB_START" ]; then exec sh -c "$VAPT_LAB_START"; fi
exec php artisan serve --host=0.0.0.0 --port=8000 --no-reload
