#!/bin/sh
set -eu

if [ "${RUN_MIGRATIONS:-true}" = "true" ]; then
  echo "[entrypoint] Running database migrations..."
  node ./scripts/migrate.mjs
  echo "[entrypoint] Database migrations complete."
fi

exec "$@"
