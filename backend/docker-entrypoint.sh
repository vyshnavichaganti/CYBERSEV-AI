#!/bin/sh
set -e

# Safe startup permission strategy for externally mounted Render/Docker disks:
# Initialize persistent directories and drop root privileges before running migrations or uvicorn.
DATA_ROOT="${CYBERSEV_DATA_DIR:-/var/data/cybersev}"
UPLOAD_DIR="${UPLOAD_STORAGE_DIR:-/app/data/uploads}"
INTERIM_DIR="/app/data/interim"
RAW_DIR="/app/data/raw"

KEV_DIR=""
if [ -n "${KEV_CACHE_PATH:-}" ]; then
    KEV_DIR="$(dirname "$KEV_CACHE_PATH")"
fi

EPSS_DIR=""
if [ -n "${EPSS_CACHE_PATH:-}" ]; then
    EPSS_DIR="$(dirname "$EPSS_CACHE_PATH")"
fi

ensure_dirs() {
    mkdir -p "$UPLOAD_DIR" "$INTERIM_DIR" "$RAW_DIR"
    if [ -d "$DATA_ROOT" ] || [ "${UPLOAD_DIR#"$DATA_ROOT"}" != "$UPLOAD_DIR" ]; then
        mkdir -p "$DATA_ROOT"
    fi
    if [ -n "$KEV_DIR" ]; then
        mkdir -p "$KEV_DIR"
    fi
    if [ -n "$EPSS_DIR" ]; then
        mkdir -p "$EPSS_DIR"
    fi
}

if [ "$(id -u)" = "0" ]; then
    ensure_dirs
    for target in "$DATA_ROOT" "$UPLOAD_DIR" "$INTERIM_DIR" "$RAW_DIR" "$KEV_DIR" "$EPSS_DIR"; do
        if [ -n "$target" ] && [ -d "$target" ]; then
            chown -R cybersev:cybersev "$target"
        fi
    done
    if command -v setpriv >/dev/null 2>&1; then
        exec setpriv --reuid="$(id -u cybersev)" --regid="$(id -g cybersev)" --clear-groups "$0" "$@"
    fi
    exec su -s /bin/sh cybersev -c 'exec "$0" "$@"' "$0" "$@"
fi

ensure_dirs
exec "$@"
