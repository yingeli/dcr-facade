#!/bin/sh
set -eu

listen_port_set=0
pending_flag=""

for arg in "$@"; do
    if [ "$pending_flag" = "--listen-port" ]; then
        listen_port_set=1
        pending_flag=""
        continue
    fi

    case "$arg" in
        --listen-port=*)
            listen_port_set=1
            ;;
        --listen-port)
            pending_flag="$arg"
            ;;
        *)
            pending_flag=""
            ;;
    esac
done

if [ "$listen_port_set" -eq 0 ]; then
    set -- --listen-port 8080 "$@"
fi

exec /usr/local/bin/dcr-facade "$@"
