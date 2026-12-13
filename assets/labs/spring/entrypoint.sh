#!/bin/sh
# Start the lab copy: the project's jar on $PORT (SPRING_DATASOURCE_* and friends come from lab.py when a database is used).
set -e
cd /app
if [ -n "$VAPT_LAB_PREPARE" ]; then sh -c "$VAPT_LAB_PREPARE"; fi
if [ -n "$VAPT_LAB_START" ]; then exec sh -c "$VAPT_LAB_START"; fi
exec java -XX:MaxRAMPercentage=70 -Djava.security.egd=file:/dev/urandom -jar app.jar \
  --server.port="${PORT:-8000}" --server.address=0.0.0.0
