#!/usr/bin/env bash
set -euo pipefail
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
JAVA_BIN="java"
if [ -x "$APP_DIR/jre/bin/java" ]; then
  JAVA_BIN="$APP_DIR/jre/bin/java"
elif [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
  JAVA_BIN="$JAVA_HOME/bin/java"
fi
PORT="${PORT:-8080}"
export AIRGAPPED="${AIRGAPPED:-true}"
exec "$JAVA_BIN" -jar "$APP_DIR/pdf-info-extractor.jar" serve --port "$PORT" "$@"
