#!/bin/sh
# Start the lab copy of an ASP.NET Core app on $PORT (all interfaces, plain HTTP: the lab has no TLS).
set -e
cd /app
export ASPNETCORE_URLS="http://0.0.0.0:${PORT:-8000}" ASPNETCORE_HTTP_PORTS="${PORT:-8000}"
if [ -n "$VAPT_LAB_PREPARE" ]; then sh -c "$VAPT_LAB_PREPARE"; fi
if [ -n "$VAPT_LAB_START" ]; then exec sh -c "$VAPT_LAB_START"; fi
exec dotnet "/app/${VAPT_LAB_ASSEMBLY}.dll"
