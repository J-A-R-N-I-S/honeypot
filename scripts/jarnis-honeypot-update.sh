#!/bin/sh
# Host-side updater for JARNIS honeypot containers.
# Pulls ghcr.io/j-a-r-n-i-s/honeypot:latest (default) or Hub
# jarnis/honeypot and recreates only matching containers whose image
# digest changed. Runs on the VPS — never inside the honeypot (no
# docker.sock in the image, not Watchtower).
#
# Discover: label com.jarnis.honeypot=1, or Config.Image is Hub
# jarnis/honeypot[:tag|@digest] or GHCR ghcr.io/j-a-r-n-i-s/honeypot
# [:tag|@digest] (exact repository; never unrelated containers).
# Multiple containers on one host are updated independently.
#
# Carried over from the old container (docker inspect):
#   env (incl. HONEYPOT_TOKEN), published ports (tcp/udp, host IP incl. IPv6),
#   volumes and bind mounts (ro/rw), network mode, labels, log driver/options
# Published container ports are compared with the new image's
# Config.ExposedPorts before the old container is stopped. A binding whose
# container port is already exposed is kept. 8080 and 8443 (images before
# December 2026) move to 80 and 443. When every other stale binding names
# the same container port and exactly one exposed port of the same protocol
# is still unused, those bindings are rewritten onto that port; the host
# address and host port stay. Any other mismatch (two or more stale container
# ports, or more than one unused exposed port) has no unique pairing — for
# example 9022/9023/9080 against 22/23/80 — so that container is left as it
# is and the two port lists are logged.
#   (if the old container had no log-opt, defaults match docker-compose.yml:
#   json-file max-size=10m max-file=3),
#   hostname/domainname (if set explicitly), --dns/--dns-search/--dns-option,
#   --add-host.
# Always set to the hardened defaults (not carried over):
#   --restart unless-stopped, --memory 64m, --cpus 0.25, --pids-limit 64,
#   --read-only, --cap-drop ALL, --security-opt no-new-privileges:true,
#   --tmpfs /tmp:size=8m,mode=1777.
# Not carried over: additional networks / aliases / static IPs, user,
#   entrypoint/cmd, workdir, sysctls, ulimits, devices, other tmpfs mounts.
#
# The SSH host key lives in /var/lib/jarnis-honeypot. If the old container had
# no mount there, a named volume is added so the fingerprint survives future
# recreates (jarnis-honeypot-state for the container named jarnis-honeypot,
# jarnis-honeypot-state-<name> for any other container).
#
# Safety: one run at a time (flock on $LOCK_FILE). A running sensor's old
# container is only removed after the new one has been running for
# $HEALTH_WAIT seconds (min 3) without a restart. A sensor that was stopped
# or paused is recreated but not started (no health gate); paused counts as
# not running. If that sensor had no state volume and the SSH host key could
# not be copied, the previous container is kept under its .jarnis-prev name
# and the run fails. Otherwise, on any error, or on SIGHUP/SIGINT/SIGTERM, the
# old container (tracked by ID, never by name) is restarted by ID (only if it
# was running and not paused) and renamed back where possible; the log and
# exit code say whether the restore fully succeeded. A state volume this run
# created is removed on rollback only when it did not exist before and is
# still empty and unused.
# Exit status: 0 = every matching container is up to date and running,
# recreated or skipped by policy; 1 = at least one recreate failed, or a
# container with the current image is not running or is paused (see the log;
# set ALLOW_STOPPED=1 for sensors that are stopped or paused on purpose).
# CLI: -h/--help prints usage and exits 0 with no Docker or network action.
#      Unknown arguments print a message on stderr and exit 2, with no action.
#      --dry-run shows what a real run would do (inspect only; no pull or recreate).
# Every run (cron, systemd timer, or manual) appends a start and end line to
# $LOG_FILE (default /var/log/jarnis-honeypot-update.log): UTC time with Z,
# trigger (cron/timer/manual), old and new image digests, and the result.
# No tokens or secrets are written to the log.
# A container that a failed `docker create` left behind is recognised by the
# unique com.jarnis.update-run label of that attempt and removed on rollback.
# com.docker.compose.* labels are not carried over: after an update a
# compose-managed sensor is a plain container (see README).
#
# Ubuntu install (systemd timer, daily including weekends). Verify the
# SHA-256 sums published in the guide / README before installing:
#   https://jarnis.io/guides/honeypot-auto-update.html
#
# Cron fallback (no systemd):
#   echo '20 4 * * * root /usr/local/sbin/jarnis-honeypot-update' > /etc/cron.d/jarnis-honeypot-update
#
# The "20 4" is host local time (crontab(5)). A host set to UTC therefore
# runs at 05:20 Europe/Vienna in winter (UTC+1) and 06:20 in summer (UTC+2).
# To pin Vienna time without changing the host timezone, set CRON_TZ in the
# cron file (suggested only; the install snippet above is unchanged):
#   CRON_TZ=Europe/Vienna
#   20 4 * * * root /usr/local/sbin/jarnis-honeypot-update
# The systemd timer OnCalendar=*-*-* 04:20:00 is likewise host local time.
#
# Disable: systemctl disable --now jarnis-honeypot-update.timer
#          rm -f /etc/cron.d/jarnis-honeypot-update
#
# Optional /etc/jarnis-honeypot-update.conf:
#   IMAGE=ghcr.io/j-a-r-n-i-s/honeypot:latest
#   NAME=jarnis-honeypot          # optional: only this container
#   ENV_FILE=/root/jarnis-honeypot.env  # used only when NAME is set
#   HEALTH_WAIT=8                 # seconds the new container must stay up (min 3)
#   LOCK_FILE=/run/jarnis-honeypot-update.lock
#   ALLOW_STOPPED=0               # 1: a stopped sensor with the current image
#                                 # is only a warning (default: run fails)
#   LOG_FILE=/var/log/jarnis-honeypot-update.log
#                                 # start/end of every run; empty disables
#                                 # a symlink is refused (log skipped, run continues)
#   UPDATE_TRIGGER=cron|timer|manual  # optional; otherwise detected
#                                 # any other value is logged as "unknown"
#
# Running manually as a non-root member of the docker group: /run is not
# writable, so set a lock file you own, e.g.
#   LOCK_FILE=$XDG_RUNTIME_DIR/jarnis-honeypot-update.lock jarnis-honeypot-update
set -eu
# No globbing: port, mount and option lists are word-split on purpose below.
set -f
# Temp files hold the token / host key: owner-only.
umask 077

usage() {
    cat <<'EOF'
Usage: jarnis-honeypot-update [options]

Pull ghcr.io/j-a-r-n-i-s/honeypot:latest (default) or an allowed Hub
image and recreate matching containers whose image digest changed.
Unrelated containers are never touched.

Options:
  -h, --help     Show this help and exit (no Docker or network action)
  --dry-run      Show what would happen; do not pull or recreate

Configuration is read from /etc/jarnis-honeypot-update.conf and from
environment variables: IMAGE, NAME, ENV_FILE, HEALTH_WAIT, LOCK_FILE,
ALLOW_STOPPED, LOG_FILE, UPDATE_TRIGGER. There are no other CLI flags;
NAME and IMAGE are not accepted as arguments. The script never prints
tokens or the env file.

The cron schedule "20 4" and the systemd timer 04:20 are host local time.
A host set to UTC therefore updates at 05:20 Europe/Vienna in winter
(UTC+1) and 06:20 in summer (UTC+2). To pin Vienna time in cron without
changing the host timezone, add CRON_TZ=Europe/Vienna to the cron file.

Every run appends a start and end line to LOG_FILE (default
/var/log/jarnis-honeypot-update.log).
EOF
}

CLI_DRY_RUN=0
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --dry-run)
            CLI_DRY_RUN=1
            shift
            ;;
        --)
            shift
            if [ $# -gt 0 ]; then
                echo "jarnis-honeypot-update: unexpected argument: $1" >&2
                echo "Try 'jarnis-honeypot-update --help' for usage." >&2
                exit 2
            fi
            break
            ;;
        -*)
            echo "jarnis-honeypot-update: unknown option: $1" >&2
            echo "Try 'jarnis-honeypot-update --help' for usage." >&2
            exit 2
            ;;
        *)
            echo "jarnis-honeypot-update: unexpected argument: $1" >&2
            echo "Try 'jarnis-honeypot-update --help' for usage." >&2
            exit 2
            ;;
    esac
done

CONF=/etc/jarnis-honeypot-update.conf
if [ -f "$CONF" ]; then
    # shellcheck disable=SC1090
    . "$CONF"
fi
IMAGE=${IMAGE:-ghcr.io/j-a-r-n-i-s/honeypot:latest}
NAME=${NAME:-}
ENV_FILE=${ENV_FILE:-/root/jarnis-honeypot.env}
HEALTH_WAIT=${HEALTH_WAIT:-8}
LOCK_FILE=${LOCK_FILE:-/run/jarnis-honeypot-update.lock}
ALLOW_STOPPED=${ALLOW_STOPPED:-0}
STATE_DIR=/var/lib/jarnis-honeypot
# Only the --dry-run CLI flag is honored. A DRY_RUN value in the conf
# or environment must not turn a cron or timer run into inspect-only.
DRY_RUN=$CLI_DRY_RUN
# Empty LOG_FILE disables the run log. Default path matches the file already
# used on hosts that redirect cron stdout there.
if [ "${LOG_FILE+set}" != set ]; then
    LOG_FILE=/var/log/jarnis-honeypot-update.log
    LOG_FILE_EXPLICIT=0
else
    LOG_FILE_EXPLICIT=1
fi

log() { echo "$(date -u +'%Y-%m-%dT%H:%M:%SZ') $*"; }

# Append exactly one line to LOG_FILE. Never call this with tokens or
# env values. Control characters in the message (CR, LF, and other
# ASCII controls, e.g. a crafted IMAGE) are stripped so one entry
# cannot become several lines.
#
# A symlink is refused, same check as LOCK_FILE: following it as root
# could append to an arbitrary file. Unlike LOCK_FILE (a symlink would
# break mutual exclusion, so the run exits), a bad log path only skips
# logging; the update itself continues. A symlink always gets a
# warning, including the default path — that is a misconfiguration,
# not the unwritable-default case of a non-root manual run, which
# stays silent. An explicit non-symlink path that cannot be written
# still warns.
run_log() {
    _rl_msg="$(date -u +'%Y-%m-%dT%H:%M:%SZ') $*"
    _rl_msg=$(printf '%s' "$_rl_msg" | LC_ALL=C tr -d '[:cntrl:]')
    if [ -z "$LOG_FILE" ] || [ "${LOG_FILE_UNWRITABLE:-0}" = 1 ]; then
        return 0
    fi
    if [ -L "$LOG_FILE" ]; then
        LOG_FILE_UNWRITABLE=1
        log "WARNING: refusing to write to $LOG_FILE — it is a symlink"
        return 0
    fi
    if ! printf '%s\n' "$_rl_msg" >> "$LOG_FILE"; then
        LOG_FILE_UNWRITABLE=1
        if [ "$LOG_FILE_EXPLICIT" = 1 ]; then
            log "WARNING: could not write to $LOG_FILE"
        fi
    fi
}

# cron / timer / manual. UPDATE_TRIGGER wins when set, but only those
# three values are accepted (control characters are stripped first);
# anything else is logged as "unknown". Otherwise a tty means manual,
# a systemd invocation id means timer, else cron.
detect_trigger() {
    _tr=
    if [ -n "${UPDATE_TRIGGER:-}" ]; then
        _tr=$UPDATE_TRIGGER
    elif [ -t 0 ] || [ -t 1 ]; then
        _tr=manual
    elif [ -n "${INVOCATION_ID:-}" ]; then
        _tr=timer
    else
        _tr=cron
    fi
    _tr=$(printf '%s' "$_tr" | LC_ALL=C tr -d '[:cntrl:]')
    case "$_tr" in
        cron|timer|manual) printf '%s' "$_tr" ;;
        *) printf 'unknown' ;;
    esac
}

TRIGGER=$(detect_trigger)
RUN_LOGGED=0
RUN_RESULT=aborted
OLD_SUMMARY=""

record_old() {
    # $1 = container name, $2 = image digest. No other fields.
    if [ -n "$OLD_SUMMARY" ]; then
        OLD_SUMMARY="$OLD_SUMMARY $1=$2"
    else
        OLD_SUMMARY="$1=$2"
    fi
}

case "$HEALTH_WAIT" in
    ''|*[!0-9]*) log "HEALTH_WAIT must be a number of seconds (got $HEALTH_WAIT)"; exit 1 ;;
esac
if [ "$HEALTH_WAIT" -lt 3 ]; then
    log "WARNING: HEALTH_WAIT=$HEALTH_WAIT is too short to catch a crash loop — using 3"
    HEALTH_WAIT=3
fi

# --- rollback state for the recreate in progress (IDs, never names) ---------
RB_NAME=""        # original container name
RB_OLD=""         # original container ID (set once it has been stopped)
RB_NEW=""         # ID of the container created by this run
RB_WAS_RUNNING=0
RB_TOKEN=""       # value of the com.jarnis.update-run label of this recreate
RB_VOL=""         # state volume added because the sensor had no state mount
RB_VOL_CREATED=0  # 1 only when RB_VOL did not exist before this recreate
RUN_SEQ=0
WORKDIR=""

# 0 when $1 and $2 are the same container. Ids may be short or full;
# docker ps -q is short, while an id captured earlier may be the full
# inspect id. Empty $2 is not a match.
same_container() {
    [ -n "$2" ] || return 1
    _sc_a=$(docker inspect --format '{{.Id}}' "$1" 2>/dev/null || true)
    _sc_b=$(docker inspect --format '{{.Id}}' "$2" 2>/dev/null || true)
    [ -n "$_sc_a" ] && [ "$_sc_a" = "$_sc_b" ]
}

# 0 when the container's state directory has a file (or could not be read).
# 1 only when it was read and contains nothing but directories.
state_volume_has_files() {
    _sv_tar="$WORKDIR/volcheck.tar"
    rm -f "$_sv_tar"
    if ! docker cp "$1:${STATE_DIR}" - >"$_sv_tar" 2>/dev/null; then
        return 0
    fi
    if [ ! -s "$_sv_tar" ]; then
        return 0
    fi
    if tar -tf "$_sv_tar" | grep -q '[^/]$'; then
        return 0
    fi
    rm -f "$_sv_tar"
    return 1
}

# Drop RB_VOL after the new container is gone. Never removes a volume that
# already existed, still has files, or is still mounted.
release_new_state_volume() {
    [ -n "$RB_VOL" ] || return 0
    if [ "$RB_VOL_CREATED" != 1 ]; then
        log "leaving state volume $RB_VOL — it existed before this run"
        return 0
    fi
    if [ "${_vol_keep:-0}" = 1 ]; then
        log "leaving state volume $RB_VOL — not empty"
        return 0
    fi
    _rel_inuse=$(docker ps -aq --filter "volume=$RB_VOL" 2>/dev/null || true)
    if [ -n "$_rel_inuse" ]; then
        log "leaving state volume $RB_VOL — still in use"
        return 0
    fi
    if docker volume rm "$RB_VOL" >/dev/null 2>&1; then
        log "removed empty state volume $RB_VOL created by this run"
    else
        log "WARNING: could not remove empty state volume $RB_VOL created by this run"
    fi
}

# IDs first, RB_NAME last. on_signal restores only while an ID is set, so a
# signal in the gap must not roll back a recreate that has already committed.
# The inspect is the command boundary between the two steps.
finish_rollback_state() {
    _fr_name=$RB_NAME
    RB_OLD=""
    RB_NEW=""
    RB_TOKEN=""
    docker inspect --format '{{.State.JarnisCommit}}' "$_fr_name" >/dev/null 2>&1 || true
    RB_NAME=""
    RB_WAS_RUNNING=0
    RB_VOL=""
    RB_VOL_CREATED=0
}

# Returns 0 only if the original container is back under its name (and
# running, if it was running before). If it was running, it is restarted by
# ID even when the rename back fails, so the sensor keeps capturing (under
# the wrong name) instead of staying silently stopped.
rollback() {
    rb_ok=0
    _vol_keep=0
    if [ "$RB_VOL_CREATED" = 1 ] && [ -n "$RB_VOL" ] && [ -n "$RB_NEW" ]; then
        if state_volume_has_files "$RB_NEW"; then
            _vol_keep=1
        fi
    fi
    if [ -n "$RB_NEW" ]; then
        docker rm -f "$RB_NEW" >/dev/null 2>&1 || log "WARNING: could not remove new container $RB_NEW"
    elif [ -n "$RB_TOKEN" ]; then
        # docker create failed half-way: a container carrying this recreate's
        # unique label may still hold the name and block the rename back.
        # Compare full ids: `docker ps -q` is a short id, RB_OLD may be full.
        for half in $(docker ps -aq --filter "label=com.jarnis.update-run=$RB_TOKEN" 2>/dev/null || true); do
            if same_container "$half" "$RB_OLD"; then
                continue
            fi
            if [ "$RB_VOL_CREATED" = 1 ] && [ -n "$RB_VOL" ]; then
                if state_volume_has_files "$half"; then
                    _vol_keep=1
                fi
            fi
            if docker rm -f "$half" >/dev/null 2>&1; then
                log "removed half-created container $half"
            else
                log "WARNING: could not remove half-created container $half"
            fi
        done
    fi
    if [ -n "$RB_OLD" ]; then
        rb_exists=1
        cur=$(docker inspect --format '{{.Name}}' "$RB_OLD" 2>/dev/null | sed 's#^/##' || true)
        if [ -z "$cur" ]; then
            log "ERROR: previous container $RB_OLD no longer exists"
            rb_ok=1
            rb_exists=0
        elif [ "$cur" != "$RB_NAME" ]; then
            if ! docker rename "$RB_OLD" "$RB_NAME" >/dev/null 2>&1; then
                log "ERROR: could not rename $RB_OLD back to $RB_NAME (it keeps the name $cur)"
                rb_ok=1
            fi
        fi
        if [ "$rb_exists" -eq 1 ] && [ "$RB_WAS_RUNNING" = 1 ]; then
            if docker start "$RB_OLD" >/dev/null 2>&1; then
                if [ "$rb_ok" -ne 0 ]; then
                    log "previous container $RB_OLD restarted by ID under the name $cur"
                fi
            else
                log "ERROR: could not start previous container $RB_NAME ($RB_OLD)"
                rb_ok=1
            fi
        fi
    fi
    release_new_state_volume
    finish_rollback_state
    return "$rb_ok"
}

# rollback + log the actual outcome
restore_previous() {
    rname=$RB_NAME
    if rollback; then
        log "previous container $rname restored"
    else
        log "ERROR: previous container $rname NOT fully restored — check 'docker ps -a'"
    fi
}

# shellcheck disable=SC2329,SC2317  # invoked via trap
cleanup() {
    _cleanup_rc=$?
    if [ -n "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
    if [ "$RUN_LOGGED" = 1 ]; then
        run_log "end trigger=$TRIGGER new=${NEW:-} old=${OLD_SUMMARY:-} result=$RUN_RESULT exit=$_cleanup_rc"
    fi
    return "$_cleanup_rc"
}

# shellcheck disable=SC2329,SC2317  # invoked via trap
on_signal() {
    trap - HUP INT TERM
    if [ -n "$RB_OLD" ] || [ -n "$RB_NEW" ]; then
        log "interrupted — restoring $RB_NAME"
        restore_previous
    else
        log "interrupted"
    fi
    RUN_RESULT="interrupted"
    exit 1
}

trap cleanup EXIT
trap on_signal HUP INT TERM

# Exact repository match for Hub jarnis/honeypot and GHCR
# ghcr.io/j-a-r-n-i-s/honeypot (optional docker.io/ prefix on Hub).
# Tag (:…) or digest (@…) only — no substring/wildcard that would
# accept honeypot-fake / honeypot-evil.
allowed_image() {
    img=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
    case "$img" in
        jarnis/honeypot|jarnis/honeypot:*|jarnis/honeypot@*|docker.io/jarnis/honeypot|docker.io/jarnis/honeypot:*|docker.io/jarnis/honeypot@*|ghcr.io/j-a-r-n-i-s/honeypot|ghcr.io/j-a-r-n-i-s/honeypot:*|ghcr.io/j-a-r-n-i-s/honeypot@*) return 0 ;;
    esac
    return 1
}

# Backward-compatible name: Hub or GHCR inventory images count as JARNIS.
hub_image() {
    allowed_image "$1"
}

is_jarnis_honeypot() {
    cid=$1
    lbl=$(docker inspect --format '{{index .Config.Labels "com.jarnis.honeypot"}}' "$cid" 2>/dev/null || true)
    case "$lbl" in
        1|true|yes) return 0 ;;
    esac
    cfg=$(docker inspect --format '{{.Config.Image}}' "$cid" 2>/dev/null || true)
    hub_image "$cfg"
}

container_envfile() {
    cid=$1
    cname=$2
    tmp=$3
    if [ -n "$NAME" ] && [ "$cname" = "$NAME" ] && [ -f "$ENV_FILE" ]; then
        cp "$ENV_FILE" "$tmp"
        chmod 600 "$tmp"
        return 0
    fi
    if ! raw=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cid"); then
        log "skip $cname — docker inspect (env) failed"
        return 1
    fi
    printf '%s\n' "$raw" | awk -F= '
            $1=="PATH" || $1=="HOME" || $1=="HOSTNAME" || $1=="TERM" { next }
            NF>=1 && $1!="" { print }
          ' > "$tmp"
    chmod 600 "$tmp"
    # HONEYPOT_CODE: the sensor keeps its token on the state volume.
    if ! grep -qE '^HONEYPOT_(TOKEN|CODE)=' "$tmp" 2>/dev/null; then
        log "skip $cname — no HONEYPOT_TOKEN in container env"
        return 2
    fi
    return 0
}

# hostip|hostport|port/proto for each published binding. IPv6 host addresses
# are unbracketed here; align_port_bindings brackets them.
raw_port_bindings() {
    docker inspect --format '{{range $p, $c := .HostConfig.PortBindings}}{{range $c}}{{.HostIp}}|{{.HostPort}}|{{$p}}{{println}}{{end}}{{end}}' "$1"
}

# One port/proto per line (22/tcp) from the image that is about to be run.
# Inspect $IMAGE, not the old container: the container still records the
# previous image's ExposedPorts.
image_exposed_ports() {
    docker inspect --format '{{range $p, $v := .Config.ExposedPorts}}{{$p}}{{println}}{{end}}' "$1"
}

# Print one "-p" per binding on stdout. Rewrite onto Config.ExposedPorts when
# the pairing is unique (see the header comment). Exit 0 and, on a rewrite,
# append one "old -> new host=..." line per rewritten binding to $3. Exit 3
# when the pairing is not unique; $3 then holds "published=... exposed=...".
# $1 = raw binding lines, $2 = exposed port lines, $3 = note file.
align_port_bindings() {
    rawf="$WORKDIR/port-bindings"
    expf="$WORKDIR/exposed-ports"
    printf '%s\n' "$1" > "$rawf"
    printf '%s\n' "$2" > "$expf"
    : > "$3"
    # awk failure must keep its status (3 = not unique). A failing command
    # that is not last in an AND list does not trip set -e.
    awk -F'|' -v note="$3" '
        NR == FNR {
            if ($0 != "") exposed[$0] = 1
            next
        }
        NF != 3 || $3 == "" { next }
        # One action. Bare statements would be patterns, and mawk prints the
        # line when an assignment pattern is true.
        {
            n++
            ip[n] = $1
            hp[n] = $2
            cp[n] = $3
        }
        END { exit align() }
        function okport(p) { return p ~ /^[0-9]+\/(tcp|udp)$/ }
        function proto(p) { return substr(p, index(p, "/") + 1) }
        function hostof(i,    hip, host) {
            hip = ip[i]
            host = hp[i]
            if (hip ~ /:/) hip = "[" hip "]"
            if (hip != "" && host != "") return hip ":" host
            if (hip != "") return hip
            if (host != "") return host
            return "(ephemeral)"
        }
        function emit(i,    hip) {
            hip = ip[i]
            if (hip ~ /:/) hip = "[" hip "]"
            if (hip != "") printf "-p %s:%s:%s\n", hip, hp[i], cp[i]
            else if (hp[i] != "") printf "-p %s:%s\n", hp[i], cp[i]
            else printf "-p %s\n", cp[i]
        }
        function sortjoin(arr,    i, j, m, keys, tmp, s, sep) {
            m = 0
            for (i in arr) { m++; keys[m] = i }
            for (i = 1; i <= m; i++) {
                for (j = i + 1; j <= m; j++) {
                    if (keys[j] < keys[i]) {
                        tmp = keys[i]; keys[i] = keys[j]; keys[j] = tmp
                    }
                }
            }
            s = ""
            sep = ""
            for (i = 1; i <= m; i++) { s = s sep keys[i]; sep = "," }
            return s
        }
        function summarize(    pubs, sep, i) {
            pubs = ""
            sep = ""
            for (i = 1; i <= n; i++) { pubs = pubs sep cp[i]; sep = "," }
            printf "published=%s exposed=%s\n", pubs, sortjoin(exposed) > note
            close(note)
        }
        function align(    i, p, u, s, uport, staleport, oldp, moved) {
            for (i = 1; i <= n; i++) {
                oldp = cp[i]
                if (oldp in exposed) continue
                if (oldp == "8080/tcp" && ("80/tcp" in exposed)) cp[i] = "80/tcp"
                else if (oldp == "8443/tcp" && ("443/tcp" in exposed)) cp[i] = "443/tcp"
                else continue
                moved = moved oldp " -> " cp[i] " host=" hostof(i) "\n"
            }
            for (p in exposed) unused[p] = 1
            for (i = 1; i <= n; i++) {
                if (cp[i] in exposed) delete unused[cp[i]]
                else stale[cp[i]] = 1
            }
            u = 0
            for (p in unused) { u++; uport = p }
            s = 0
            for (p in stale) { s++; staleport = p }
            if (s == 0) {
                if (moved != "") printf "%s", moved > note
                close(note)
                for (i = 1; i <= n; i++) emit(i)
                return 0
            }
            if (s != 1 || u != 1 || !okport(staleport) || !okport(uport) || proto(staleport) != proto(uport)) {
                summarize()
                return 3
            }
            if (moved != "") printf "%s", moved > note
            for (i = 1; i <= n; i++) {
                if (cp[i] != staleport) continue
                oldp = cp[i]
                cp[i] = uport
                printf "%s -> %s host=%s\n", oldp, uport, hostof(i) > note
            }
            close(note)
            for (i = 1; i <= n; i++) emit(i)
            return 0
        }
    ' "$expf" "$rawf" && return 0
    return $?
}

# One "-v SRC:DST[:ro]" per mount (named volumes, anonymous volumes by their
# generated name, bind mounts). tmpfs mounts are skipped (the fixed
# --tmpfs /tmp replaces them). Exit 2: inspect failed. Exit 1: a path that
# cannot be passed through -v safely (whitespace, comma, colon).
carried_mounts() {
    raw=$(docker inspect --format '{{range .Mounts}}{{.Type}}|{{if eq .Type "volume"}}{{.Name}}{{else}}{{.Source}}{{end}}|{{.Destination}}|{{.RW}}{{println}}{{end}}' "$1") || return 2
    printf '%s\n' "$raw" | awk -F'|' '
        $0 == "" { next }
        $1 != "volume" && $1 != "bind" { next }
        $2 == "" || $3 == "" { bad = 1; next }
        $2 ~ /[[:space:],:]/ || $3 ~ /[[:space:],:]/ { bad = 1; next }
        { printf "-v %s:%s%s\n", $2, $3, ($4 == "false" ? ":ro" : "") }
        END { exit bad }
      '
}

# Network mode, hostname/domainname (only if set explicitly), log driver and
# options, DNS settings and extra hosts. Exit 2: inspect failed. Exit 1: a
# value with whitespace (cannot be word-split safely).
carried_options() {
    cid=$1
    daemon_log=$(docker info --format '{{.LoggingDriver}}' 2>/dev/null || true)
    raw=$(docker inspect --format 'net|{{.HostConfig.NetworkMode}}
host|{{.Config.Hostname}}
domain|{{.Config.Domainname}}
logdrv|{{.HostConfig.LogConfig.Type}}
{{range $k, $v := .HostConfig.LogConfig.Config}}logopt|{{$k}}={{$v}}
{{end}}{{range .HostConfig.Dns}}dns|{{.}}
{{end}}{{range .HostConfig.DnsSearch}}dnssearch|{{.}}
{{end}}{{range .HostConfig.DnsOptions}}dnsopt|{{.}}
{{end}}{{range .HostConfig.ExtraHosts}}addhost|{{.}}
{{end}}' "$cid") || return 2
    printf '%s\n' "$raw" | awk -F'|' -v short="$(printf '%.12s' "$cid")" -v dlog="$daemon_log" '
        $0 == "" { next }
        {
            k = $1; v = substr($0, length(k) + 2)
            if (v == "") next
            if (v ~ /[[:space:]]/) { bad = 1; next }
        }
        k == "net"      { if (v == "host" || v ~ /^container:/) sharedns = 1
                          if (v != "default" && v != "bridge") print "--network " v; next }
        k == "host"     { if (v != short && !sharedns) print "--hostname " v; next }
        k == "domain"   { if (!sharedns) print "--domainname " v; next }
        k == "logdrv"   { if (v != dlog) print "--log-driver " v; next }
        k == "logopt"   { print "--log-opt " v; next }
        k == "dns"      { print "--dns " v; next }
        k == "dnssearch"{ print "--dns-search " v; next }
        k == "dnsopt"   { print "--dns-option " v; next }
        k == "addhost"  { print "--add-host " v; next }
        END { exit bad }
      '
}

# Effective log driver of the recreated container: the explicit --log-driver
# carried from the old container (carried_options prints it only when it
# differs from the daemon default), otherwise the daemon default.
# $1 = carried options (one flag per line), $2 = daemon default driver.
effective_log_driver() {
    eld=$(printf '%s\n' "$1" | sed -n 's/^--log-driver //p' | tail -n 1)
    [ -n "$eld" ] || eld=$2
    printf '%s' "$eld"
}

# Succeeds when the compose log defaults (max-size=10m, max-file=3) must be
# added: no carried --log-opt line and the effective driver is json-file.
# An unknown driver (daemon query failed, nothing carried) is left alone.
log_defaults_needed() {
    if printf '%s\n' "$1" | grep -q '^--log-opt '; then
        return 1
    fi
    ldn_daemon=$(docker info --format '{{.LoggingDriver}}' 2>/dev/null || true)
    [ "$(effective_log_driver "$1" "$ldn_daemon")" = json-file ]
}

# Labels set on the container (not inherited from its image) as a label file.
# com.jarnis.honeypot is always set by recreate itself; com.docker.compose.*
# labels are dropped (the recreated container is not managed by compose).
container_labels() {
    cid=$1
    out=$2
    # shellcheck disable=SC2016  # Go template, not shell expansion
    fmt='{{range $k, $v := .Config.Labels}}{{$k}}={{$v}}{{println}}{{end}}'
    img=$(docker inspect --format '{{.Image}}' "$cid") || return 1
    docker inspect --format "$fmt" "$cid" > "$out.c" || return 1
    docker image inspect --format "$fmt" "$img" > "$out.i" 2>/dev/null || : > "$out.i"
    grep -vxF -f "$out.i" "$out.c" | grep -v -e '^com\.jarnis\.honeypot=' -e '^com\.jarnis\.update-run=' -e '^com\.docker\.compose\.' -e '^$' > "$out" || true
    rm -f "$out.c" "$out.i"
}

default_state_volume() {
    cname=$1
    if [ "$cname" = "jarnis-honeypot" ]; then
        echo "jarnis-honeypot-state"
    else
        echo "jarnis-honeypot-state-$(printf '%s' "$cname" | tr -c 'A-Za-z0-9_.-' '-')"
    fi
}

recreate() {
    cid=$1
    cname=$2
    new_id=$3
    RB_VOL=""
    RB_VOL_CREATED=0
    was_paused=0

    if ! raw_ports=$(raw_port_bindings "$cid"); then
        log "skip $cname — docker inspect (ports) failed"
        return 1
    fi
    if ! printf '%s\n' "$raw_ports" | awk -F'|' 'NF == 3 && $3 != "" { found = 1 } END { exit (found ? 0 : 1) }'; then
        log "skip $cname — no published ports"
        return 2
    fi
    # Before stop/rename: a mismatch must not replace the sensor with a
    # binding the new process does not listen on.
    if ! exposed=$(image_exposed_ports "$IMAGE"); then
        log "abort $cname — docker inspect (image ExposedPorts) failed; keeping the container"
        return 1
    fi
    note="$WORKDIR/port-align.txt"
    rc=0
    ports=$(align_port_bindings "$raw_ports" "$exposed" "$note") || rc=$?
    case "$rc" in
        0) ;;
        3)
            detail=$(cat "$note" 2>/dev/null || true)
            log "ERROR: $cname — published container ports do not match ExposedPorts of $IMAGE ($detail); no unique mapping, keeping the container"
            return 1
            ;;
        *)
            log "abort $cname — could not compare published ports with ExposedPorts of $IMAGE; keeping the container"
            return 1
            ;;
    esac
    if [ -s "$note" ]; then
        log "$cname: rewritten port binding to match ExposedPorts of $IMAGE: $(cat "$note")"
    fi
    if [ -z "$(printf '%s' "$ports" | tr -d '[:space:]')" ]; then
        log "abort $cname — port alignment produced no bindings; keeping the container"
        return 1
    fi
    envf="$WORKDIR/env"
    rm -f "$envf"
    rc=0
    container_envfile "$cid" "$cname" "$envf" || rc=$?
    if [ "$rc" -ne 0 ]; then
        return "$rc"
    fi
    # Drop previous image identity from the carried env; recreate sets fresh
    # -e JARNIS_IMAGE_REF / JARNIS_IMAGE_DIGEST below (no duplicates).
    if [ -f "$envf" ]; then
        awk -F= '
            $1 == "JARNIS_IMAGE_REF" || $1 == "JARNIS_IMAGE_DIGEST" { next }
            { print }
          ' "$envf" > "$envf.img" && mv "$envf.img" "$envf"
        chmod 600 "$envf"
    fi
    # Image identity for the sensor check-in (optional digest when RepoDigest exists).
    img_env="-e
JARNIS_IMAGE_REF=$IMAGE"
    if [ -n "${IMAGE_DIGEST:-}" ]; then
        img_env="$img_env
-e
JARNIS_IMAGE_DIGEST=$IMAGE_DIGEST"
    fi
    rc=0
    mounts=$(carried_mounts "$cid") || rc=$?
    if [ "$rc" -eq 2 ]; then
        log "skip $cname — docker inspect (mounts) failed"
        return 1
    elif [ "$rc" -ne 0 ]; then
        log "skip $cname — mount path not supported by the updater (whitespace, comma or colon)"
        return 2
    fi
    rc=0
    opts=$(carried_options "$cid") || rc=$?
    if [ "$rc" -eq 2 ]; then
        log "skip $cname — docker inspect (options) failed"
        return 1
    elif [ "$rc" -ne 0 ]; then
        log "skip $cname — network/log/DNS option with whitespace not supported by the updater"
        return 2
    fi
    # Log limits: hardening always enforces memory/cpu/…, but log opts were only
    # carried from the old container. If it had none AND its effective driver
    # is json-file, apply the compose defaults so recreated sensors do not grow
    # unbounded json-file logs (Seniba). `opts` holds one flag per LINE, so the
    # check is line-anchored (Seniba gate 2026-11-09 F1). Any carried
    # --log-opt, and any other driver (local, journald, syslog, none, …), is
    # left exactly as it was.
    if log_defaults_needed "$opts"; then
        opts="$opts
--log-opt max-size=10m
--log-opt max-file=3"
    fi
    labelf="$WORKDIR/labels"
    if ! container_labels "$cid" "$labelf"; then
        log "skip $cname — docker inspect (labels) failed"
        return 1
    fi
    # Running and Paused together: a paused container reports Running=true.
    # Treat paused like stopped (recreate, do not start).
    sensor_state=$(docker inspect --format '{{.State.Running}} {{.State.Paused}}' "$cid" 2>/dev/null || true)
    if [ -z "$sensor_state" ]; then
        log "skip $cname — docker inspect (state) failed"
        return 1
    fi

    migrate_key=0
    if ! printf '%s\n' "$mounts" | grep -q ":${STATE_DIR}\(:ro\)\{0,1\}\$"; then
        vol=$(default_state_volume "$cname")
        mounts="$mounts -v ${vol}:${STATE_DIR}"
        migrate_key=1
        RB_VOL=$vol
        if docker volume inspect "$vol" >/dev/null 2>&1; then
            RB_VOL_CREATED=0
        else
            RB_VOL_CREATED=1
        fi
        log "$cname has no mount on $STATE_DIR — adding volume $vol (keeps the SSH host key)"
    fi

    old="${cname}.jarnis-prev.$$"
    log "updating $cname"
    RB_NAME=$cname
    RUN_SEQ=$((RUN_SEQ + 1))
    RB_TOKEN="$(date +%s).$$.$RUN_SEQ"
    RB_WAS_RUNNING=0
    was_paused=0
    case "$sensor_state" in
        "true false") RB_WAS_RUNNING=1 ;;
        "true true") was_paused=1 ;;
    esac
    if ! docker stop "$cid" >/dev/null; then
        log "abort $cname — docker stop failed, container left as is"
        if [ "$RB_WAS_RUNNING" = 1 ]; then
            docker start "$cid" >/dev/null 2>&1 || true
        fi
        RB_NAME=""
        RB_TOKEN=""
        return 1
    fi
    # From here on rollback() restores the original, addressed by its ID.
    RB_OLD=$cid
    if ! docker rename "$cid" "$old" >/dev/null; then
        log "abort $cname — docker rename failed"
        restore_previous
        return 1
    fi
    # word-splitting of ports/mounts/opts/img_env is intentional (repeated flags)
    # shellcheck disable=SC2086
    if ! new_cid=$(docker create --name "$cname" --restart unless-stopped \
        --memory 64m --cpus 0.25 --pids-limit 64 \
        --read-only --cap-drop ALL --security-opt no-new-privileges:true \
        --tmpfs /tmp:size=8m,mode=1777 \
        --label-file "$labelf" \
        --label com.jarnis.honeypot=1 \
        --label "com.jarnis.update-run=$RB_TOKEN" \
        --env-file "$envf" \
        $img_env \
        $opts \
        $ports \
        $mounts \
        "$IMAGE") || [ -z "$new_cid" ]; then
        log "recreate failed $cname — docker create failed"
        restore_previous
        return 1
    fi
    RB_NEW=$new_cid
    rm -f "$envf"

    if [ "$migrate_key" -eq 1 ]; then
        # Old container without a state mount: if it was not --read-only,
        # its host key sits in its writable layer. Seed the new volume so
        # the fingerprint does not change. On the running path this is best
        # effort (a fresh volume makes the sensor generate and persist a
        # key). On the stopped/paused path the previous container is the
        # only copy: keep it when the copy fails.
        keytar="$WORKDIR/key.tar"
        if docker cp "$cid:${STATE_DIR}/ssh_host_ecdsa" - >"$keytar" 2>/dev/null \
            && [ -s "$keytar" ] \
            && docker cp - "$new_cid:${STATE_DIR}/" <"$keytar" 2>/dev/null; then
            log "carried SSH host key from $cname into the state volume"
        else
            if [ "$RB_WAS_RUNNING" != 1 ]; then
                log "ERROR: $cname — SSH host key copy failed; keeping previous container $old (not removed)"
                rm -f "$keytar"
                finish_rollback_state
                return 1
            fi
            log "no persisted SSH host key in $cname — a new key is generated once and kept from now on"
        fi
        rm -f "$keytar"
    fi

    if [ "$RB_WAS_RUNNING" != 1 ]; then
        # The original was stopped or paused: never start it. Keep the new
        # container created but stopped (no health gate — nothing runs) and
        # commit. The next run sees it with the current image and applies
        # the ALLOW_STOPPED check.
        finish_rollback_state
        if ! docker rm "$cid" >/dev/null; then
            log "WARNING: new $cname is created (stopped), but the previous container $cid could not be removed"
        fi
        if [ "$was_paused" = 1 ]; then
            log "recreated $cname ($new_id) — left stopped (sensor was paused)"
        else
            log "recreated $cname ($new_id) — left stopped, as it was"
        fi
        return 0
    fi
    if ! docker start "$new_cid" >/dev/null; then
        log "recreate failed $cname — new container did not start"
        restore_previous
        return 1
    fi
    # Health gate: the new container must still be running, without a
    # restart, after HEALTH_WAIT seconds. Only then the old one is removed.
    sleep "$HEALTH_WAIT"
    st=$(docker inspect --format '{{.State.Running}} {{.RestartCount}}' "$new_cid" 2>/dev/null || true)
    if [ "$st" != "true 0" ]; then
        log "recreate failed $cname — new container not healthy after ${HEALTH_WAIT}s (running/restarts: ${st:-gone})"
        docker logs --tail 10 "$new_cid" 2>&1 | sed 's/^/  | /' || true
        restore_previous
        return 1
    fi
    # Healthy: commit. Clear the rollback ids BEFORE touching the old
    # container, so a signal from here on never removes the new one.
    # RB_NAME is cleared last (see finish_rollback_state).
    finish_rollback_state
    if ! docker rm "$cid" >/dev/null; then
        log "WARNING: new $cname is running, but the previous container $cid could not be removed"
    fi
    log "recreated $cname ($new_id)"
    return 0
}

RUN_LOGGED=1
run_log "start trigger=$TRIGGER image=$IMAGE dry_run=$DRY_RUN"
log "start trigger=$TRIGGER"

if ! command -v docker >/dev/null 2>&1; then
    RUN_RESULT="docker not found"
    log "docker not found"
    exit 1
fi

if ! allowed_image "$IMAGE"; then
    RUN_RESULT="IMAGE not allowed"
    log "IMAGE must be jarnis/honeypot (Docker Hub) or ghcr.io/j-a-r-n-i-s/honeypot (got $IMAGE)"
    exit 1
fi

# One run at a time (timer and manual run). Default lock in /run (root-owned
# 0755, same path under systemd and manually); not /tmp (the unit uses
# PrivateTmp=yes) and not /run/lock (world-writable: symlink/DoS by local
# users). Opened with <> (no truncation); symlinks are refused.
if command -v flock >/dev/null 2>&1; then
    if [ -L "$LOCK_FILE" ]; then
        RUN_RESULT="lock is a symlink"
        log "refusing lock file $LOCK_FILE — it is a symlink"
        exit 1
    fi
    exec 9<>"$LOCK_FILE"
    if ! flock -n 9; then
        RUN_RESULT="lock held"
        log "another jarnis-honeypot-update run holds $LOCK_FILE — exit"
        exit 0
    fi
else
    log "WARNING: flock not found — running without a lock"
fi

WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/jarnis-hp.XXXXXX")

if [ "$DRY_RUN" = 1 ]; then
    log "dry-run: not pulling, not recreating"
    if NEW=$(docker inspect --format '{{.Id}}' "$IMAGE" 2>/dev/null); then
        log "dry-run: local $IMAGE is $NEW"
    else
        NEW=""
        log "dry-run: $IMAGE is not present locally — a real run would docker pull"
    fi
else
    if ! docker pull "$IMAGE" >/dev/null; then
        RUN_RESULT="pull failed"
        log "pull failed $IMAGE"
        exit 1
    fi
    NEW=$(docker inspect --format '{{.Id}}' "$IMAGE")
fi

# RepoDigest of the pulled/local IMAGE → sha256:… for JARNIS_IMAGE_DIGEST.
# No RepoDigest (or unexpected format) → leave unset; recreate omits -e.
IMAGE_DIGEST=""
_repo_digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE" 2>/dev/null || true)
case "$_repo_digest" in
    *@sha256:[0-9a-f][0-9a-f]*)
        _d=${_repo_digest##*@}
        case "$_d" in
            sha256:[0-9a-f][0-9a-f]*)
                # Accept only lowercase hex of length 64+prefix (71 chars).
                if [ "${#_d}" -eq 71 ]; then
                    IMAGE_DIGEST=$_d
                fi
                ;;
        esac
        ;;
    sha256:[0-9a-f][0-9a-f]*)
        if [ "${#_repo_digest}" -eq 71 ]; then
            IMAGE_DIGEST=$_repo_digest
        fi
        ;;
esac
unset _repo_digest _d

ids=$(docker ps -aq)
if [ -z "$ids" ]; then
    RUN_RESULT="no containers"
    log "no containers — skip"
    exit 0
fi

found=0
updated=0
failed=0
skipped=0
stopped=0
for cid in $ids; do
    cname=$(docker inspect --format '{{.Name}}' "$cid" | sed 's#^/##')
    case "$cname" in
        *.jarnis-prev.*)
            log "WARNING: leftover container $cname from an interrupted update — not touched. If it is running, it is the previous sensor restarted after a failed rename back: sort out the names by hand (docker ps -a)"
            continue
            ;;
    esac
    if [ -n "$NAME" ] && [ "$cname" != "$NAME" ]; then
        continue
    fi
    if ! is_jarnis_honeypot "$cid"; then
        continue
    fi
    found=$((found + 1))
    old=$(docker inspect --format '{{.Image}}' "$cid")
    record_old "$cname" "$old"
    if [ "$DRY_RUN" = 1 ]; then
        if [ -z "$NEW" ]; then
            log "dry-run: would pull and recreate $cname (old $old)"
        elif [ "$old" = "$NEW" ]; then
            log "dry-run: would leave $cname up to date"
        else
            log "dry-run: would recreate $cname ($old -> $NEW)"
        fi
        continue
    fi
    if [ "$old" = "$NEW" ]; then
        # A stopped sensor under the name (e.g. left by a failed restore)
        # must not pass as "up to date": warn and fail the run.
        # Paused reports Running=true. Same rule as a stopped sensor.
        sensor_state=$(docker inspect --format '{{.State.Running}} {{.State.Paused}}' "$cid" 2>/dev/null || true)
        if [ "$sensor_state" = "true false" ]; then
            log "up to date $cname"
            continue
        fi
        if [ "$sensor_state" = "true true" ]; then
            if [ "$ALLOW_STOPPED" = 1 ]; then
                log "WARNING: $cname has the current image but is paused (ALLOW_STOPPED=1 — not failing)"
            else
                log "ERROR: $cname has the current image but is NOT running (paused) — check 'docker ps -a' and start it (docker start $cname); set ALLOW_STOPPED=1 if it is stopped on purpose"
                stopped=$((stopped + 1))
            fi
            continue
        fi
        if [ "$ALLOW_STOPPED" = 1 ]; then
            log "WARNING: $cname has the current image but is not running (ALLOW_STOPPED=1 — not failing)"
        else
            log "ERROR: $cname has the current image but is NOT running — check 'docker ps -a' and start it (docker start $cname); set ALLOW_STOPPED=1 if it is stopped on purpose"
            stopped=$((stopped + 1))
        fi
        continue
    fi
    rc=0
    recreate "$cid" "$cname" "$NEW" || rc=$?
    case "$rc" in
        0) updated=$((updated + 1)) ;;
        2) skipped=$((skipped + 1)) ;;
        *) failed=$((failed + 1)) ;;
    esac
done

if [ "$found" -eq 0 ]; then
    RUN_RESULT="no JARNIS honeypot containers"
    log "no JARNIS honeypot containers — skip"
    exit 0
fi
if [ "$DRY_RUN" = 1 ]; then
    RUN_RESULT="dry-run found=$found"
    log "dry-run done found=$found"
    exit 0
fi
RUN_RESULT="done found=$found updated=$updated skipped=$skipped failed=$failed stopped=$stopped"
log "$RUN_RESULT"
if [ "$failed" -gt 0 ] || [ "$stopped" -gt 0 ]; then
    exit 1
fi
exit 0
