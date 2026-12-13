#!/bin/sh
# Start the lab copy: the compiled server, run from the project folder so relative templates and files resolve.
set -e
cd "$VAPT_LAB_APP_DIR"
if [ -n "$VAPT_LAB_PREPARE" ]; then sh -c "$VAPT_LAB_PREPARE"; fi
if [ -n "$VAPT_LAB_START" ]; then exec sh -c "$VAPT_LAB_START"; fi
exec /usr/local/bin/app
