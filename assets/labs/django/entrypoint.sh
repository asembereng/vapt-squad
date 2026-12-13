#!/bin/sh
# Start the lab copy: create the SQLite database, apply migrations, serve on port 8000.
set -e
cd "$VAPT_LAB_APP_DIR"
python manage.py migrate --noinput --run-syncdb
if [ -n "$VAPT_LAB_PREPARE" ]; then sh -c "$VAPT_LAB_PREPARE"; fi
if [ -n "$VAPT_LAB_START" ]; then exec sh -c "$VAPT_LAB_START"; fi
# --insecure serves static files with DEBUG off; it exists only when django.contrib.staticfiles is installed
if python manage.py help runserver 2>/dev/null | grep -q -- "--insecure"; then
  exec python manage.py runserver 0.0.0.0:8000 --noreload --insecure
fi
exec python manage.py runserver 0.0.0.0:8000 --noreload
