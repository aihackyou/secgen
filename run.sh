#!/bin/sh
cd "$(dirname "$0")" && exec python3 app.py --host "${SECGEN_HOST:-127.0.0.1}" --port "${SECGEN_PORT:-8088}"
