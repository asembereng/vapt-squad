#!/bin/sh
# Start the lab copy with uvicorn (FastAPI) or gunicorn (Flask) on $PORT.
set -e
cd "$VAPT_LAB_APP_DIR"
if [ -n "$VAPT_LAB_PREPARE" ]; then sh -c "$VAPT_LAB_PREPARE"; fi
if [ -n "$VAPT_LAB_START" ]; then exec sh -c "$VAPT_LAB_START"; fi
if [ "$VAPT_LAB_PY_SERVER" = "gunicorn" ]; then
  exec gunicorn --bind "0.0.0.0:${PORT:-8000}" --workers 2 "$VAPT_LAB_APP_MODULE"
fi
exec uvicorn "$VAPT_LAB_APP_MODULE" --host 0.0.0.0 --port "${PORT:-8000}"
