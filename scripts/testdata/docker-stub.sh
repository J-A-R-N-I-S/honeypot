#!/bin/sh
# Minimal stateful docker stand-in for update_script_test.go. State lives in
# $STUB_STATE/c/<id>/{name,image,running,labels} and $STUB_STATE/v/<volume>/.
# Only the commands and --format templates used by jarnis-honeypot-update.sh
# are implemented.
#   STUB_CREATE_FAIL_LEAVE=1  docker create registers a container under the
#                             target name, then fails (half-done create).
#   STUB_CREATE_FAIL=1        docker create fails cleanly (no container).
#   STUB_RENAME_FAIL_TO=name  renaming any container to this name fails.
#   STUB_DAEMON_LOG=driver    `docker info` LoggingDriver (default json-file).
#   STUB_START_FAIL=1         `docker start` fails for a container whose image
#                             is $STUB_NEW_ID (the one this run created).
#   STUB_VOLUME_NONEMPTY=1    a volume this run creates gets a file in it.
#   STUB_PS_FILTER_SHORT=1    `docker ps` with a filter prints 12-char ids.
#   STUB_MIRROR_RUN_LABEL=1   copy com.jarnis.update-run labels from a new
#                             container onto every container that already
#                             existed (so the rollback guard is observable).
#   STUB_SIGNAL_AT=commit     `docker inspect` of {{.State.JarnisCommit}}
#                             sends SIGTERM to the updater (the parent).
#   STUB_KEY_PRESENT=1        `docker cp` of the SSH host key succeeds.
#   $STUB_STATE/c/<id>/opts   optional net/log option lines for carried_options
#                             (default: net|bridge + logdrv|json-file).
#   $STUB_STATE/c/<id>/mounts optional Mounts template output. An empty file
#                             means the container has no mounts.
#   $STUB_STATE/c/<id>/paused "true" when State.Paused is set (default false).
#   $STUB_STATE/c/<id>/ports  PortBindings lines "hostip|hostport|port/proto"
#                             (default: |2222|22/tcp).
#   STUB_EXPOSED_PORTS        image Config.ExposedPorts, comma or space
#                             separated (default 22/tcp). Empty means none.
# docker create writes its argv (one per line) to $STUB_STATE/c/<new>/create_args.
# When create gets --env-file, its contents are copied to $STUB_STATE/c/<new>/env.
# STUB_REPO_DIGEST: value for `docker image inspect … RepoDigests` (default
# ghcr.io/j-a-r-n-i-s/honeypot@sha256:aaa…64). Empty STUB_REPO_DIGEST fails the
# inspect (no RepoDigest).
set -eu
S=$STUB_STATE
echo "$*" >> "$S/calls.log"

find_id() { # id, unique prefix (>=12), or name -> id
    [ -n "${1:-}" ] || return 1
    pref=""
    npref=0
    for d in "$S"/c/*; do
        [ -d "$d" ] || continue
        id=$(basename "$d")
        if [ "$id" = "$1" ] || [ "$(cat "$d/name")" = "$1" ]; then
            echo "$id"
            return 0
        fi
        if [ "${#1}" -ge 12 ]; then
            case "$id" in
                "$1"*) pref=$id; npref=$((npref + 1)) ;;
            esac
        fi
    done
    if [ "$npref" -eq 1 ]; then
        echo "$pref"
        return 0
    fi
    return 1
}
name_taken() {
    for d in "$S"/c/*; do
        [ -d "$d" ] || continue
        [ "$(cat "$d/name")" = "$1" ] && return 0
    done
    return 1
}
ensure_volume() { # name
    created=0
    if [ ! -d "$S/v/$1" ]; then
        created=1
    fi
    mkdir -p "$S/v/$1"
    if [ "$created" -eq 1 ] && [ "${STUB_VOLUME_NONEMPTY:-0}" = 1 ]; then
        echo seed > "$S/v/$1/ssh_host_ecdsa"
    fi
}

cmd=$1; shift
case "$cmd" in
    pull) exit 0 ;;
    info) echo "${STUB_DAEMON_LOG:-json-file}"; exit 0 ;;
    volume)
        sub=$1; shift
        case "$sub" in
            inspect)
                name=""
                while [ $# -gt 0 ]; do
                    case "$1" in
                        --format) shift 2 ;;
                        *) name=$1; shift ;;
                    esac
                done
                [ -n "$name" ] && [ -d "$S/v/$name" ] || exit 1
                exit 0
                ;;
            rm)
                name=$1
                [ -d "$S/v/$name" ] || exit 1
                rm -rf "${S:?}/v/$name"
                exit 0
                ;;
        esac
        echo "stub: unsupported docker volume $sub" >&2
        exit 1
        ;;
    ps)
        label=""
        volfilter=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --filter)
                    case "$2" in
                        label=*) label=${2#label=} ;;
                        volume=*) volfilter=${2#volume=} ;;
                    esac
                    shift 2
                    ;;
                *) shift ;;
            esac
        done
        for d in "$S"/c/*; do
            [ -d "$d" ] || continue
            if [ -n "$label" ] && ! grep -qxF "$label" "$d/labels" 2>/dev/null; then
                continue
            fi
            if [ -n "$volfilter" ]; then
                if [ ! -f "$d/volmounts" ] || ! grep -qxF "$volfilter" "$d/volmounts" 2>/dev/null; then
                    continue
                fi
            fi
            id=$(basename "$d")
            if [ -n "$label$volfilter" ] && [ "${STUB_PS_FILTER_SHORT:-0}" = 1 ]; then
                printf '%.12s\n' "$id"
            else
                printf '%s\n' "$id"
            fi
        done
        exit 0
        ;;
    logs) exit 0 ;;
    image)
        sub=${1:-}; shift || true
        case "$sub" in
            inspect)
                fmt=; ref=
                while [ $# -gt 0 ]; do
                    case "$1" in
                        --format) fmt=$2; shift 2 ;;
                        *) ref=$1; shift ;;
                    esac
                done
                case "$fmt" in
                    *RepoDigest*)
                        # Explicit empty → no digest (caller must not set env).
                        if [ "${STUB_REPO_DIGEST+set}" = set ] && [ -z "$STUB_REPO_DIGEST" ]; then
                            exit 1
                        fi
                        printf '%s\n' "${STUB_REPO_DIGEST:-ghcr.io/j-a-r-n-i-s/honeypot@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
                        exit 0
                        ;;
                esac
                exit 1
                ;;
            *)
                echo "stub: unsupported docker image $sub" >&2
                exit 1
                ;;
        esac
        ;;
    inspect)
        [ "$1" = "--format" ] || exit 1
        fmt=$2; ref=$3
        if [ "$fmt" = '{{.State.JarnisCommit}}' ]; then
            if [ "${STUB_SIGNAL_AT:-}" = commit ]; then
                kill -TERM "$PPID" 2>/dev/null || true
            fi
            exit 0
        fi
        if [ "$ref" = "$STUB_IMAGE" ] || [ "$ref" = "$STUB_NEW_ID" ]; then
            case "$fmt" in
                *ExposedPorts*)
                    # ${var-default} so an explicit empty value means no EXPOSE.
                    _exp=${STUB_EXPOSED_PORTS-22/tcp}
                    if [ -n "$_exp" ]; then
                        _oldifs=$IFS
                        IFS=' ,'
                        for _p in $_exp; do
                            [ -n "$_p" ] && printf '%s\n' "$_p"
                        done
                        IFS=$_oldifs
                    fi
                    exit 0
                    ;;
            esac
            echo "$STUB_NEW_ID"
            exit 0
        fi
        id=$(find_id "$ref") || { echo "no such container $ref" >&2; exit 1; }
        d="$S/c/$id"
        case "$fmt" in
            '{{.Id}}') printf '%s\n' "$id" ;;
            '{{.Name}}') echo "/$(cat "$d/name")" ;;
            '{{.Image}}') cat "$d/image" ;;
            '{{.State.Running}}') cat "$d/running" ;;
            '{{.State.Paused}}')
                if [ -f "$d/paused" ]; then cat "$d/paused"; else echo false; fi
                ;;
            '{{.State.Running}} {{.State.Paused}}')
                if [ -f "$d/paused" ]; then p=$(cat "$d/paused"); else p=false; fi
                echo "$(cat "$d/running") $p"
                ;;
            '{{.State.Running}} {{.RestartCount}}') echo "$(cat "$d/running") 0" ;;
            *com.jarnis.honeypot*) sed -n 's/^com\.jarnis\.honeypot=//p' "$d/labels" ;;
            '{{.Config.Image}}') echo "other/image:latest" ;;
            *PortBindings*)
                if [ -f "$d/ports" ]; then cat "$d/ports"; else echo "|2222|22/tcp"; fi
                ;;
            *Config.Env*) printf 'HONEYPOT_TOKEN=hpt_stub\nPATH=/bin\n' ;;
            *Mounts*)
                if [ -f "$d/mounts" ]; then cat "$d/mounts"; else echo "volume|jarnis-honeypot-state|/var/lib/jarnis-honeypot|true"; fi
                ;;
            net*) if [ -f "$d/opts" ]; then cat "$d/opts"; else printf 'net|bridge\nlogdrv|json-file\n'; fi ;;
            *Config.Labels*) echo "com.jarnis.honeypot=1" ;;
            *) echo "stub: unknown format $fmt" >&2; exit 1 ;;
        esac
        exit 0 ;;
    stop)
        id=$(find_id "$1") || exit 1
        echo false > "$S/c/$id/running"; exit 0 ;;
    start)
        id=$(find_id "$1") || exit 1
        if [ "${STUB_START_FAIL:-0}" = 1 ] && [ "$(cat "$S/c/$id/image")" = "$STUB_NEW_ID" ]; then
            echo "start failed" >&2
            exit 1
        fi
        echo true > "$S/c/$id/running"; exit 0 ;;
    rename)
        id=$(find_id "$1") || exit 1
        if [ -n "${STUB_RENAME_FAIL_TO:-}" ] && [ "$2" = "$STUB_RENAME_FAIL_TO" ]; then
            echo "rename refused (stub)" >&2; exit 1
        fi
        if name_taken "$2"; then echo "name $2 in use" >&2; exit 1; fi
        echo "$2" > "$S/c/$id/name"; exit 0 ;;
    rm)
        [ "$1" = "-f" ] && shift
        id=$(find_id "$1") || exit 1
        rm -rf "${S:?}/c/$id"; exit 0 ;;
    create)
        argv=$(printf '%s\n' "$@")
        name=""
        labels=""
        vollist=""
        statevol=""
        envfile=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --name) name=$2; shift 2 ;;
                --label) labels="$labels$2
"; shift 2 ;;
                --env-file) envfile=$2; shift 2 ;;
                -v)
                    spec=$2; shift 2
                    vname=${spec%%:*}
                    dest=${spec#*:}
                    dest=${dest%%:*}
                    case "$vname" in
                        /*) ;;
                        *)
                            ensure_volume "$vname"
                            vollist="$vollist$vname
"
                            if [ "$dest" = "/var/lib/jarnis-honeypot" ]; then
                                statevol=$vname
                            fi
                            ;;
                    esac
                    ;;
                *) shift ;;
            esac
        done
        if name_taken "$name"; then echo "name $name in use" >&2; exit 1; fi
        if [ "${STUB_CREATE_FAIL:-0}" = 1 ]; then echo "create failed" >&2; exit 1; fi
        n=$(find "$S/c" -mindepth 1 -maxdepth 1 | wc -l | tr -d " ")
        id="new$n"
        mkdir -p "$S/c/$id"
        echo "$name" > "$S/c/$id/name"
        echo "$STUB_NEW_ID" > "$S/c/$id/image"
        echo false > "$S/c/$id/running"
        printf '%s' "$labels" > "$S/c/$id/labels"
        printf '%s' "$vollist" > "$S/c/$id/volmounts"
        if [ -n "$statevol" ]; then
            printf '%s\n' "$statevol" > "$S/c/$id/statevol"
        fi
        printf '%s\n' "$argv" > "$S/c/$id/create_args"
        if [ -n "$envfile" ] && [ -f "$envfile" ]; then
            cp "$envfile" "$S/c/$id/env"
            chmod 600 "$S/c/$id/env"
        fi
        if [ "${STUB_MIRROR_RUN_LABEL:-0}" = 1 ]; then
            printf '%s\n' "$labels" | while IFS= read -r line; do
                case "$line" in
                    com.jarnis.update-run=*)
                        for od in "$S"/c/*; do
                            [ -d "$od" ] || continue
                            [ "$(basename "$od")" = "$id" ] && continue
                            printf '%s\n' "$line" >> "$od/labels"
                        done
                        ;;
                esac
            done
        fi
        if [ "${STUB_CREATE_FAIL_LEAVE:-0}" = 1 ]; then
            echo "create failed half-way" >&2; exit 1
        fi
        echo "$id"; exit 0 ;;
    cp)
        src=$1
        dst=${2:-}
        case "$src" in
            -)
                idpart=${dst%%:*}
                id=$(find_id "$idpart") || exit 1
                if [ -f "$S/c/$id/statevol" ]; then
                    vol=$(cat "$S/c/$id/statevol")
                    mkdir -p "$S/v/$vol"
                    cat > "$S/v/$vol/ssh_host_ecdsa"
                else
                    cat >/dev/null
                fi
                exit 0
                ;;
            *:*)
                ref=${src%%:*}
                path=${src#*:}
                [ "$dst" = "-" ] || exit 1
                id=$(find_id "$ref") || exit 1
                case "$path" in
                    /var/lib/jarnis-honeypot/ssh_host_ecdsa)
                        if [ "${STUB_KEY_PRESENT:-0}" != 1 ]; then
                            echo "no such file" >&2
                            exit 1
                        fi
                        echo "stub-host-key"
                        exit 0
                        ;;
                    /var/lib/jarnis-honeypot)
                        vol=""
                        if [ -f "$S/c/$id/statevol" ]; then
                            vol=$(cat "$S/c/$id/statevol")
                        fi
                        [ -n "$vol" ] && [ -d "$S/v/$vol" ] || exit 1
                        tar -C "$S/v/$vol" -cf - .
                        exit 0
                        ;;
                esac
                echo "stub: cp path $path" >&2
                exit 1
                ;;
        esac
        echo "stub: unsupported docker cp" >&2
        exit 1
        ;;
esac
echo "stub: unsupported docker $cmd" >&2
exit 1
