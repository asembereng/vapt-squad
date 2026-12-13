#!/bin/sh
# Start the lab copy: the project's start script, or its main file. PORT and the database variables come from lab.py.
set -e
cd "$VAPT_LAB_APP_DIR"
if [ -n "$VAPT_LAB_PREPARE" ]; then sh -c "$VAPT_LAB_PREPARE"; fi
if [ -n "$VAPT_LAB_START" ]; then exec sh -c "$VAPT_LAB_START"; fi
if node -e "process.exit((require('./package.json').scripts||{}).start?0:1)"; then exec npm start --silent; fi
main=$(node -e "console.log(require('./package.json').main||'')")
for f in "$main" server.js app.js index.js src/server.js src/app.js src/index.js dist/main.js dist/index.js; do
  [ -n "$f" ] && [ -f "$f" ] && exec node "$f"
done
echo "vapt-squad lab: no start script or main file found; use lab.py up --start" >&2; exit 1
