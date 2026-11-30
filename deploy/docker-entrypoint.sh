#!/bin/sh
set -e
mkdir -p "${SIGCH_DATA_DIR:-/app/data}"
exec node server.js
