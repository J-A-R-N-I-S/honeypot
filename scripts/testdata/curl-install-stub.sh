#!/bin/sh
# curl stand-in for install_script_test.go.
# Logs argv only (never stdin) to $STUB_STATE/curl.log.
# https://get.docker.com is the Docker install fixture and never leaves the VM.
# https://127.0.0.1 and https://localhost are forwarded to the real curl.
# Every other URL is refused so a test cannot reach jarnis.io.
set -eu
printf '%s\n' "$*" >> "${STUB_STATE:?}/curl.log"
url=
for a in "$@"; do
    case "$a" in
        http://*|https://*) url=$a ;;
    esac
done
case "$url" in
    https://get.docker.com|https://get.docker.com/*)
        if [ "${STUB_ALLOW_DOCKER_INSTALL:-0}" != 1 ]; then
            printf '%s\n' 'curl: blocked in test' >&2
            exit 1
        fi
        out=
        while [ $# -gt 0 ]; do
            case "$1" in
                -o|--output)
                    out=$2
                    shift 2
                    ;;
                *)
                    shift
                    ;;
            esac
        done
        if [ -z "$out" ]; then
            exit 1
        fi
        if [ "${STUB_DOCKER_INSTALL_OK:-0}" = 1 ]; then
            cat > "$out" <<'EOS'
#!/bin/sh
/usr/bin/ln -sfn "${STUB_DOCKER_BIN:?}" "${STUB_DOCKER_LINK:?}"
exit 0
EOS
            exit 0
        fi
        if [ "${STUB_DOCKER_INSTALL_FAIL:-0}" = 1 ]; then
            printf '%s\n' '#!/bin/sh' 'exit 1' > "$out"
            exit 0
        fi
        printf '%s\n' '#!/bin/sh' 'exit 0' > "$out"
        exit 0
        ;;
    https://127.0.0.1/*|https://127.0.0.1:*/*|https://localhost/*|https://localhost:*/*)
        exec "${STUB_REAL_CURL:?}" "$@"
        ;;
    *)
        printf '%s\n' 'curl: refused host in test' >&2
        exit 1
        ;;
esac
