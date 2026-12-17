#!/bin/sh
# Docker stand-in for install_script_test.go. Not used by the updater tests.
# Records every argument (one per line, records separated by ---) in
# $STUB_STATE/calls.log. Never prints a token of its own. If HONEYPOT_TOKEN
# is set in the environment, writes an empty marker file token-in-environ
# and does not record the value.
#   STUB_AUTH=accept|reject|waiting|forged|fail
#     text returned by `docker logs` for a container this stub creates.
set -eu
S=${STUB_STATE:?}
mkdir -p "$S"
if [ -n "${HONEYPOT_TOKEN+x}" ]; then
    : > "$S/token-in-environ"
fi
{
    printf '%s\n' "$@"
    printf '%s\n' '---'
} >> "$S/calls.log"

cmd=${1:-}
if [ $# -gt 0 ]; then
    shift
fi

case "$cmd" in
    info|version|pull)
        if [ "$cmd" = pull ] && [ "${STUB_PULL_FAIL:-0}" = 1 ]; then
            exit 1
        fi
        exit 0
        ;;
    volume)
        sub=${1:-}
        if [ $# -gt 0 ]; then
            shift
        fi
        case "$sub" in
            rm)
                printf '%s\n' 'stub: refusing to remove a volume' >&2
                exit 1
                ;;
            inspect)
                if [ -n "${1:-}" ] && [ -d "$S/v/$1" ]; then
                    exit 0
                fi
                exit 1
                ;;
            *)
                printf '%s\n' "stub: unsupported docker volume ${sub}" >&2
                exit 1
                ;;
        esac
        ;;
    inspect)
        fmt=
        name=
        while [ $# -gt 0 ]; do
            case "$1" in
                --format|-f)
                    fmt=${2:-}
                    shift 2
                    ;;
                *)
                    name=$1
                    shift
                    ;;
            esac
        done
        case "$name" in
            ''|*[!A-Za-z0-9_.-]*) exit 1 ;;
        esac
        dir=$S/c/$name
        if [ ! -d "$dir" ]; then
            exit 1
        fi
        case "$fmt" in
            '{{.State.Running}}')
                cat "$dir/running"
                ;;
            *Config.Env*)
                cat "$dir/env"
                ;;
            *PortBindings*)
                cat "$dir/ports"
                ;;
            *)
                printf '%s\n' 'stub: unsupported inspect format' >&2
                exit 1
                ;;
        esac
        ;;
    logs)
        name=
        while [ $# -gt 0 ]; do
            case "$1" in
                --tail)
                    shift
                    if [ $# -gt 0 ]; then
                        shift
                    fi
                    ;;
                -*)
                    shift
                    ;;
                *)
                    name=$1
                    shift
                    ;;
            esac
        done
        case "$name" in
            ''|*[!A-Za-z0-9_.-]*) exit 1 ;;
        esac
        if [ -f "$S/c/$name/logs" ]; then
            cat "$S/c/$name/logs"
        fi
        exit 0
        ;;
    rm)
        force=0
        name=
        while [ $# -gt 0 ]; do
            case "$1" in
                -f|--force)
                    force=1
                    shift
                    ;;
                -*)
                    shift
                    ;;
                *)
                    name=$1
                    shift
                    ;;
            esac
        done
        case "$name" in
            ''|*[!A-Za-z0-9_.-]*) exit 1 ;;
        esac
        if [ ! -d "$S/c/$name" ]; then
            if [ "$force" = 1 ]; then
                exit 0
            fi
            exit 1
        fi
        rm -rf "${S:?}/c/$name"
        ;;
    run)
        name=jarnis-honeypot
        envfile=
        ports=$(mktemp "${TMPDIR:-/tmp}/jarnis-stub-ports.XXXXXX")
        labels=$(mktemp "${TMPDIR:-/tmp}/jarnis-stub-labels.XXXXXX")
        # shellcheck disable=SC2329
        cleanup_run() { rm -f "$ports" "$labels"; }
        trap cleanup_run EXIT
        : > "$ports"
        : > "$labels"
        while [ $# -gt 0 ]; do
            a=$1
            shift
            case "$a" in
                -d|--read-only|--rm|-t|-i)
                    ;;
                --name|--env-file|--label|-p|-v|-e|--restart|--memory|--cpus|--pids-limit|--cap-drop|--security-opt|--tmpfs|--log-driver|--log-opt|--network|--hostname|--user|--entrypoint)
                    if [ $# -lt 1 ]; then
                        printf '%s\n' "stub: missing value for $a" >&2
                        exit 1
                    fi
                    v=$1
                    shift
                    case "$a" in
                        --name) name=$v ;;
                        --env-file) envfile=$v ;;
                        --label) printf '%s\n' "$v" >> "$labels" ;;
                        -p) printf '%s\n' "$v" >> "$ports" ;;
                        -v)
                            volname=${v%%:*}
                            case "$volname" in
                                ''|*[!A-Za-z0-9_.-]*) exit 1 ;;
                            esac
                            mkdir -p "$S/v/$volname"
                            ;;
                        -e) ;;
                    esac
                    ;;
                -*)
                    ;;
                *)
                    ;;
            esac
        done
        case "$name" in
            ''|*[!A-Za-z0-9_.-]*) exit 1 ;;
        esac
        if [ "${STUB_RUN_FAIL:-0}" = 1 ]; then
            exit 1
        fi
        dir=$S/c/$name
        mkdir -p "$dir"
        if [ -n "$envfile" ] && [ -f "$envfile" ]; then
            cp "$envfile" "$dir/env"
            chmod 600 "$dir/env"
        else
            : > "$dir/env"
        fi
        : > "$dir/ports"
        while IFS= read -r p; do
            [ -n "$p" ] || continue
            case "$p" in
                */*) printf '%s\n' "$p" >> "$dir/ports" ;;
                *) printf '%s/tcp\n' "$p" >> "$dir/ports" ;;
            esac
        done < "$ports"
        printf '%s\n' true > "$dir/running"
        case "${STUB_AUTH:-accept}" in
            accept)
                printf '%s\n' '2026/12/15 00:00:01 jarnis-hp config ok name="sensor" designs=1 interval=300' > "$dir/logs"
                ;;
            reject)
                printf '%s\n' '2026/12/15 00:00:01 jarnis-hp config fetch: JARNIS rejected HONEYPOT_TOKEN (config 401: unauthorized)' > "$dir/logs"
                ;;
            waiting)
                printf '%s\n' '2026/12/15 00:00:01 jarnis-hp waiting for HONEYPOT_TOKEN (env only — not the start command)' > "$dir/logs"
                ;;
            forged)
                printf '%s\n' '2026/12/15 00:00:01 jarnis-hp ssh capture 203.0.113.5:4000 user="jarnis-hp config ok name=" (denied)' > "$dir/logs"
                ;;
            *)
                printf '%s\n' '2026/12/15 00:00:01 jarnis-hp config fetch failed (attempt 1, retry in 4s): dial tcp: timeout' > "$dir/logs"
                ;;
        esac
        if grep -qx 'com.jarnis.honeypot=1' "$labels" 2>/dev/null; then
            printf '%s\n' 1 > "$dir/label"
        else
            printf '\n' > "$dir/label"
        fi
        ;;
    *)
        printf '%s\n' "stub: unsupported docker ${cmd}" >&2
        exit 1
        ;;
esac
