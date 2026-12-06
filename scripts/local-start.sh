#!/bin/sh
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ "${1#/}" = "$1" ] || [ ! -x "$1" ] ||
    { [ "$#" -eq 2 ] && [ "$2" != --bootstrap ]; }; then
    printf '%s\n' 'Usage: scripts/local-start.sh /absolute/path/to/sr-python [--bootstrap]' >&2
    exit 2
fi

case ${XDG_DATA_HOME:-} in
    /*) data_home=$XDG_DATA_HOME ;;
    *)
        case ${HOME:-} in
            /*) data_home=$HOME/.local/share ;;
            *) printf '%s\n' 'An absolute HOME or XDG_DATA_HOME is required.' >&2; exit 2 ;;
        esac
        ;;
esac
data_dir=$data_home/scarcity-router/server
if [ "${2:-}" = --bootstrap ]; then
    if [ ! -t 0 ] || [ ! -t 1 ]; then
        printf '%s\n' 'Run make bootstrap personally in a private terminal without redirection.' >&2
        exit 2
    fi
    # The SR command can initialize a store; this shortcut is for an existing one.
    if [ ! -f "$data_dir/server-state.sqlite3" ]; then
        printf '%s\n' 'No SR state found. Wait for make start in the same environment to report listening.' >&2
        exit 2
    fi
    exec "$1" -m scarcity_router.control_server --data-dir "$data_dir" --issue-bootstrap-claim
fi
http_port=${FOUNDRY_NATIVE_HTTP_PORT-8787}
worker_port=${FOUNDRY_NATIVE_WORKER_PORT-8790}
for port in "$http_port" "$worker_port"; do
    case $port in
        ''|0*|*[!0-9]*|??????*) valid=false ;;
        *) valid=true ;;
    esac
    if [ "$valid" = false ] || [ "$port" -gt 65535 ]; then
        printf '%s\n' 'Native HTTP and worker ports must be decimal integers from 1 to 65535.' >&2
        exit 2
    fi
done
if [ "$http_port" = "$worker_port" ]; then
    printf '%s\n' 'Native HTTP and worker ports must be distinct.' >&2
    exit 2
fi
mi_dir=${FOUNDRY_MI_DIR:-}
mi_digest=${FOUNDRY_MI_SHA256:-}
if [ -n "${FOUNDRY_MI_IMAGE_ID:-}" ]; then
    printf '%s\n' 'FOUNDRY_MI_IMAGE_ID is only supported for the Compose path.' >&2
    exit 2
fi
if [ -n "$mi_dir" ] || [ -n "$mi_digest" ]; then
    if [ -z "$mi_dir" ] || [ -z "$mi_digest" ]; then
        printf '%s\n' 'Native MI requires FOUNDRY_MI_DIR and FOUNDRY_MI_SHA256 together.' >&2
        exit 2
    fi
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
    "$1" -B "$script_dir/local_runtime.py" --native-mi-check
    set -- "$1" --mi-config "$mi_dir/trust.json"
fi
printf 'Starting SR for http://127.0.0.1:%s/admin\nSR data directory: %s\n' "$http_port" "$data_dir"
printf '%s\n' 'SR reports when it is listening; press Ctrl-C to stop.'
python=$1
shift
exec "$python" -m scarcity_router.control_server --host 127.0.0.1 --port "$http_port" --data-dir "$data_dir" \
    --worker-listen-host 127.0.0.1 --worker-listen-port "$worker_port" "$@"
