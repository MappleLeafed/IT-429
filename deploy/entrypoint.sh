#!/bin/sh
# ROLE=server  -> the scenario server SS_j and the demo console
# ROLE=device  -> one user's device agent SD_i (PROFILE picks which user)
set -e

PORT="${PORT:-5000}"

if [ "$ROLE" = "device" ]; then
    : "${PROFILE:?ROLE=device needs PROFILE, e.g. alice}"
    : "${SERVER:?ROLE=device needs SERVER, e.g. server:5000}"
    exec python src/device_app.py \
        --profile "$PROFILE" \
        --port "$PORT" \
        --server "$SERVER" \
        ${DEVICE_ADVERTISE:+--advertise "$DEVICE_ADVERTISE"} \
        --data-dir /data
fi

exec python src/server.py --port "$PORT"
