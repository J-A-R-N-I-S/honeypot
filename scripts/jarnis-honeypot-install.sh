#!/bin/sh
# One-command installer for the JARNIS honeypot sensor.
# Standalone: at runtime it needs only Docker, a POSIX sh, and a Linux host.
# It does not source any other file from this repository.
#
# Customer entry (the website serves this same file; the SHA-256 lives in
# the guide, not here):
#   sh jarnis-honeypot-install.sh
# Prompts are read from /dev/tty so `curl … | sh` works (stdin is the script).
#
# Token acceptance is NOT the Docker healthcheck. A missing or rejected
# token stays healthy for up to JARNIS_TOKEN_WAIT_MAX (default 24h).
# The signal is a log line whose message (after the Go log timestamp) is:
#   accept  jarnis-hp config ok name=…
#           internal/jarnis/poller.go success branch, only after parseConfig
#           accepted ok:true and a honeypot id (internal/jarnis/client.go)
#   reject  jarnis-hp config fetch: JARNIS rejected HONEYPOT_TOKEN
#           internal/jarnis/poller.go (401/403 on the first fetch)
#           or jarnis-hp HONEYPOT_TOKEN rejected …
#           internal/jarnis/authwatch.go
#   missing jarnis-hp waiting for HONEYPOT_TOKEN
#           cmd/jarnis-honeypot/main.go (token absent or shorter than 20)
# The match is anchored at the start of the message so a captured username
# cannot forge it (%q escapes newlines). The last matching line wins.
#
# POSIX sh (dash or bash). Customer-facing text is German (Sie) or English.
set -eu
set -f
umask 077

LANG_CODE=en
YES=0
REPLACE=0
VPS=0
NO_DOCKER_INSTALL=0
REPLACE_CONFIRMED=0
CODE_SPENT=0
TOKEN=
TOKEN_FILE=
INSTALL_CODE=
PORTS_ARG=
PORTS_MODE=default
IMAGE=jarnis/honeypot:latest
CONNECT_TIMEOUT=${CONNECT_TIMEOUT:-60}
ENV_FILE=${ENV_FILE:-/root/jarnis-honeypot.env}
NAME=jarnis-honeypot
VOLUME=jarnis-honeypot-state
STATE_DIR=/var/lib/jarnis-honeypot
TTY_OPENED=0
ENV_TMP=
REDEEM_BODY=
REDEEM_URL=
REDEEM_CA=
REDEEM_MAX=30
EXISTED=0
CREATED=0
BUSY_CSV=
OURS=
PORTS=
DEFAULT_PORTS='9022:22 9023:23 9080:80 9443:443 9025:25 9587:587 9465:465 9143:143 9993:993 9110:110 9995:995'
VPS_PORTS='22:22 23:23 80:80 443:443 25:25 587:587 465:465 143:143 993:993 110:110 995:995'
PORT_FMT='{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{.HostPort}}:{{$p}}{{"\n"}}{{end}}{{end}}'
ENV_FMT='{{range .Config.Env}}{{println .}}{{end}}'

cleanup() {
    if [ -n "${ENV_TMP:-}" ]; then
        rm -f "$ENV_TMP"
    fi
    if [ -n "${REDEEM_BODY:-}" ]; then
        rm -f "$REDEEM_BODY"
    fi
}
trap cleanup EXIT

result() {
    _status=$1
    _text=$2
    if [ "$_status" != 0 ] && [ "$CODE_SPENT" = 1 ]; then
        _text=$(msg_with_used_code "$_text")
    fi
    printf '%s\n' "$_text"
    exit "$_status"
}

msg_code_used() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Code ist verbraucht, bitte im Portal einen neuen Code holen.'
    else
        printf '%s' 'The code has been used. Get a new code in the portal.'
    fi
}

# After a successful redeem the code cannot be used again. A later failure
# says so, and it never claims that nothing changed.
msg_with_used_code() {
    _base=$1
    case "$_base" in
        *'nichts geändert'*)
            _base='Fehler: Der Lauf ist nach dem Einlösen fehlgeschlagen.'
            ;;
        *'Nothing was changed'*|*'nothing was changed'*)
            _base='Error: The run failed after the code was redeemed.'
            ;;
    esac
    printf '%s %s' "$_base" "$(msg_code_used)"
}

pick_lang() {
    case "$1" in
        de|de_*|de.*|DE|DE_*|DE.*|deutsch|Deutsch|german|German)
            LANG_CODE=de
            ;;
        en|en_*|en.*|EN|EN_*|EN.*|C|C.*|POSIX|english|English)
            LANG_CODE=en
            ;;
        *)
            return 1
            ;;
    esac
    return 0
}

usage() {
    if [ "$LANG_CODE" = de ]; then
        cat <<'EOF'
Aufruf: jarnis-honeypot-install.sh [Optionen] [hpi_CODE]

Installiert den JARNIS-Honeypot (Image jarnis/honeypot auf Docker Hub)
auf den Standard-Ports und verbindet den Sensor mit Ihrem hpt_-Token.
Am Ende steht genau eine Zeile: Erfolg oder Fehler.

Optionen:
  -h, --help                 diese Hilfe (keine Änderung)
  --yes, -y                  keine Rückfragen (Standard-Ports; belegte
                             Ports brechen ab)
  --vps                      die üblichen Host-Ports (22, 23, 80, 443
                             und die Mail-Ports) statt 9022 usw.
                             Port 22 kollidiert mit sshd.
  --ports LISTE              Host:Container, Komma oder Leerzeichen
                             (alle elf Container-Ports genau einmal)
  --install-code CODE        einmaliger Code aus dem Portal (hpi_…).
                             Wird per HTTPS bei jarnis.io gegen den
                             Token getauscht. Der Code geht an curl
                             nur über die Standardeingabe. Gibt es
                             bereits einen Container, kommt die
                             Rückfrage vor dem Tausch, auch bei
                             gleichen Ports. Ein
                             Nein verbraucht den Code nicht.
                             Der Code geht auch ohne die Option.
                             Ohne --vps und --ports nimmt das Skript
                             die üblichen Ports (22, 23, 80, 443,
                             Mail), wo sie frei sind, sonst 9022,
                             9080 usw. Ein bestehender Sensor behält
                             seine Ports.
  --no-docker-install        Docker nicht automatisch installieren
                             (Rückfrage, oder Abbruch mit --yes)
  --token-file DATEI         Token aus der ersten Zeile einer Datei
  --replace                  bestehenden Container ersetzen, wenn Ports
                             oder Token abweichen (Volume bleibt)
  --lang de|en               Sprache (sonst LANG bzw. LC_ALL)
  --connect-timeout SEK      Wartezeit auf die Annahme (Vorgabe 60, 1–120)
  --image NAME               nur jarnis/honeypot auf Docker Hub

Die Option --token wird abgelehnt, weil der Wert in der Prozessliste
stünde. Übergeben Sie den Token über HONEYPOT_TOKEN, --token-file,
--install-code oder die verdeckte Eingabe. --install-code schließt
ein Token aus. Der Token geht an Docker ausschließlich über
--env-file (/root/jarnis-honeypot.env, Modus 600).
Eingaben kommen von /dev/tty, damit curl … | sh funktioniert.
Schlägt die verdeckte Eingabe fehl, wird der Token nicht sichtbar
gelesen.
Ohne Terminal und ohne Token bricht das Skript ab. Die Standard-Ports
werden ohne Frage verwendet. Sind sie belegt, zeigt ein Terminal die
Liste und fragt nach VPS-Ports oder einer neuen Liste.
--vps belegt Port 22. sshd vorher auf einen anderen Port verlegen:
Port in sshd_config ändern, die Firewall für den neuen Port freigeben,
sshd neu laden, die neue Verbindung testen und erst dann die alte
schließen. Dieses Skript ändert sshd, seine Konfiguration und die
Firewall nicht. Das Volume jarnis-honeypot-state wird nie gelöscht.

Beispiel (Token in der Umgebung, nicht in der Befehlszeile):
  sh jarnis-honeypot-install.sh --yes
EOF
    else
        cat <<'EOF'
Usage: jarnis-honeypot-install.sh [options] [hpi_CODE]

Install the JARNIS honeypot (Docker Hub image jarnis/honeypot) on the
default ports and connect the sensor with your hpt_ token.
The script ends with exactly one line: success or failure.

Options:
  -h, --help                 show this help (no changes)
  --yes, -y                  no questions (default ports; busy ports stop)
  --vps                      the usual host ports (22, 23, 80, 443 and
                             the mail ports) instead of 9022 etc.
                             Port 22 collides with sshd.
  --ports LIST               host:container pairs, commas or spaces
                             (each of the eleven container ports once)
  --install-code CODE        one-time code from the portal (hpi_…).
                             Redeemed over HTTPS at jarnis.io for the
                             token. The code is passed to curl only on
                             standard input. If a container already
                             exists, the question comes before the
                             redeem, including when the ports match.
                             Declining does not use
                             the code.
                             The code also works without the option.
                             Without --vps and --ports the script takes
                             the usual ports (22, 23, 80, 443, mail)
                             where they are free, else 9022, 9080 etc.
                             An existing sensor keeps its ports.
  --no-docker-install        do not install Docker automatically
                             (ask, or stop when --yes is set)
  --token-file FILE          token from the first line of a file
  --replace                  recreate the container when ports or token
                             differ (the volume is kept)
  --lang de|en               language (otherwise LANG or LC_ALL)
  --connect-timeout SECONDS  how long to wait for acceptance (default 60, 1–120)
  --image NAME               Docker Hub jarnis/honeypot only

The option --token is rejected because the value would be visible in
the process list. Pass the token with HONEYPOT_TOKEN, --token-file,
--install-code, or the hidden prompt. --install-code excludes a token.
Docker receives the token only via --env-file
(/root/jarnis-honeypot.env, mode 600).
Prompts are read from /dev/tty so curl … | sh works.
If the hidden prompt cannot turn echo off, the token is not read visibly.
With no terminal and no token the script stops. Default ports are used
without a question. If they are busy, a terminal shows the list and
asks for the VPS ports or a new list.
--vps publishes port 22. Move sshd to another port first: change the
port in sshd_config, open the firewall for the new port, reload sshd,
test the new connection, and only then close the old one. This script
never changes sshd, its configuration, or the firewall. The volume
jarnis-honeypot-state is never deleted.

Example (token in the environment, not on the command line):
  sh jarnis-honeypot-install.sh --yes
EOF
    fi
}

usage_error() {
    if [ "$LANG_CODE" = de ]; then
        result 2 "Fehler: $1 Siehe --help."
    else
        result 2 "Error: $1 See --help."
    fi
}

bi_usage() {
    if [ "$LANG_CODE" = de ]; then
        usage_error "$1"
    else
        usage_error "$2"
    fi
}

msg_notty() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Ohne Terminal läuft das Skript nur nicht-interaktiv mit Flags (zum Beispiel --yes und die Umgebungsvariable HONEYPOT_TOKEN). Es wurde nichts geändert. Siehe --help.'
    else
        printf '%s' 'Error: Without a terminal the installer only runs non-interactively with flags (for example --yes and the HONEYPOT_TOKEN environment variable). Nothing was changed. See --help.'
    fi
}

msg_root() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Bitte führen Sie das Skript als root aus, zum Beispiel mit sudo. Es wurde nichts geändert.'
    else
        printf '%s' 'Error: Please run the installer as root, for example with sudo. Nothing was changed.'
    fi
}

msg_os() {
    if [ "$LANG_CODE" = de ]; then
        printf 'Fehler: Unterstützt wird nur Linux (amd64, arm64, arm/v7). Diese Maschine meldet %s/%s. Es wurde nichts geändert.' "$1" "$2"
    else
        printf 'Error: Only Linux (amd64, arm64, arm/v7) is supported. This machine reports %s/%s. Nothing was changed.' "$1" "$2"
    fi
}

msg_docker_missing() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Docker ist nicht installiert. Im nicht-interaktiven Modus wird Docker nicht installiert. Installieren Sie Docker und starten Sie das Skript erneut. Es wurde nichts geändert.'
    else
        printf '%s' 'Error: Docker is not installed. In non-interactive mode Docker is not installed for you. Install Docker and run the installer again. Nothing was changed.'
    fi
}

msg_docker_declined() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Docker ist nicht installiert. Die Installation wurde nicht bestätigt. Es wurde nichts geändert.'
    else
        printf '%s' 'Error: Docker is not installed. Installation was not confirmed. Nothing was changed.'
    fi
}

msg_docker_offer() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Docker ist nicht installiert. Soll das offizielle Installationsskript von https://get.docker.com jetzt ausgeführt werden? Dabei wird Software aus dem Internet installiert. [j/N]'
    else
        printf '%s' 'Docker is not installed. Run the official install script from https://get.docker.com now? That installs software from the internet. [y/N]'
    fi
}

msg_docker_auto() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Docker ist nicht installiert. Das offizielle Installationsskript von https://get.docker.com wird jetzt ausgeführt.'
    else
        printf '%s' 'Docker is not installed. Running the official install script from https://get.docker.com now.'
    fi
}

msg_docker_install_failed() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Docker konnte nicht installiert werden. Bitte installieren Sie Docker von Hand und starten Sie das Skript erneut.'
    else
        printf '%s' 'Error: Docker could not be installed. Install Docker yourself and run the installer again.'
    fi
}

msg_docker_still_missing() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Das Installationsskript für Docker wurde ausgeführt, aber der Befehl docker ist weiterhin nicht verfügbar.'
    else
        printf '%s' 'Error: The Docker install script ran, but the docker command is still not available.'
    fi
}

msg_no_curl() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: curl fehlt, daher kann Docker nicht installiert werden. Bitte installieren Sie Docker von Hand.'
    else
        printf '%s' 'Error: curl is missing, so Docker cannot be installed. Please install Docker yourself.'
    fi
}

msg_docker_down() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Docker antwortet nicht. Bitte starten Sie den Docker-Dienst und führen Sie das Skript erneut aus.'
    else
        printf '%s' 'Error: Docker is not responding. Start the Docker service and run the installer again.'
    fi
}

msg_vps_warn() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Warnung: Die VPS-Ports belegen Port 22. Das kollidiert mit sshd. sshd vorher auf einen anderen Port verlegen: Port in sshd_config ändern, die Firewall für den neuen Port freigeben, sshd neu laden, die neue Verbindung testen und erst dann die alte schließen. Dieses Skript ändert sshd nicht.'
    else
        printf '%s' 'Warning: The VPS ports publish port 22. That collides with sshd. Move sshd to another port first: change the port in sshd_config, open the firewall for the new port, reload sshd, test the new connection, and only then close the old one. This script does not change sshd.'
    fi
}

msg_port22() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Port 22 ist belegt und kollidiert mit sshd. Es wurde nichts gestartet. sshd und seine Konfiguration wurden nicht verändert. sshd vorher auf einen anderen Port verlegen: Port in sshd_config ändern, die Firewall für den neuen Port freigeben, sshd neu laden, die neue Verbindung testen und erst dann die alte schließen.'
    else
        printf '%s' 'Error: Port 22 is in use and collides with sshd. Nothing was started. sshd and its configuration were not changed. Move sshd to another port first: change the port in sshd_config, open the firewall for the new port, reload sshd, test the new connection, and only then close the old one.'
    fi
}

msg_ports_enter() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Bitte geben Sie elf Zuordnungen Host:Container ein (dieselben Container-Ports, durch Leerzeichen oder Kommas getrennt).'
    else
        printf '%s' 'Enter eleven host:container pairs (the same container ports, separated by spaces or commas).'
    fi
}

msg_bad_ports() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Die Portliste ist ungültig. Erwartet werden elf Zuordnungen Host:Container für die Container-Ports 22, 23, 80, 443, 25, 587, 465, 143, 993, 110 und 995, jeder Host-Port genau einmal. Siehe --help.'
    else
        printf '%s' 'Error: The port list is invalid. Eleven host:container pairs are required, for container ports 22, 23, 80, 443, 25, 587, 465, 143, 993, 110 and 995, each host port once. See --help.'
    fi
}

msg_bad_answer() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Die Antwort wurde nicht erkannt. Bitte starten Sie das Skript erneut. Es wurde nichts geändert.'
    else
        printf '%s' 'Error: That answer was not understood. Run the installer again. Nothing was changed.'
    fi
}

msg_token_prompt() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Bitte geben Sie den Honeypot-Token ein. Die Eingabe ist verdeckt und wird nicht angezeigt.'
    else
        printf '%s' 'Enter the honeypot token. The input is hidden and will not be shown.'
    fi
}

msg_missing_token() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Es wurde kein Token übergeben. Setzen Sie die Umgebungsvariable HONEYPOT_TOKEN, verwenden Sie --token-file oder die verdeckte Eingabe an einem Terminal. Die Option --token wird nicht angenommen. Es wurde kein Container gestartet.'
    else
        printf '%s' 'Error: No token was provided. Set the HONEYPOT_TOKEN environment variable, use --token-file, or the hidden prompt on a terminal. The option --token is not accepted. No container was started.'
    fi
}

msg_stty_failed() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Die verdeckte Eingabe ist nicht möglich, weil stty -echo fehlgeschlagen ist. Der Token wird nicht sichtbar eingelesen. Setzen Sie HONEYPOT_TOKEN oder verwenden Sie --token-file. Es wurde nichts geändert.'
    else
        printf '%s' 'Error: The hidden prompt is not available because stty -echo failed. The token is not read visibly. Set HONEYPOT_TOKEN or use --token-file. Nothing was changed.'
    fi
}

msg_token_file() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Die Token-Datei kann nicht gelesen werden. Erwartet wird eine normale, lesbare Datei. Ein Symlink wird abgelehnt. Es wurde nichts geändert.'
    else
        printf '%s' 'Error: The token file cannot be read. A regular readable file is required. A symlink is refused. Nothing was changed.'
    fi
}

msg_token_flag() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Die Option --token ist nicht erlaubt, weil der Wert in der Prozessliste stünde. Setzen Sie HONEYPOT_TOKEN, verwenden Sie --token-file oder die verdeckte Eingabe.'
    else
        printf '%s' 'The option --token is not allowed, because the value would be visible in the process list. Set HONEYPOT_TOKEN, use --token-file, or the hidden prompt.'
    fi
}

msg_bad_token() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Das Token hat nicht das erwartete Format (Beginn hpt_, mindestens 40 Zeichen, kein abgeschnittenes Präfix). Es wurde kein Container gestartet.'
    else
        printf '%s' 'Error: The token does not have the expected format (starts with hpt_, at least 40 characters, not a truncated prefix). No container was started.'
    fi
}

msg_bad_install_code() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Der Installationscode hat nicht das erwartete Format. Es wurde keine Verbindung aufgebaut und kein Container gestartet.'
    else
        printf '%s' 'Error: The install code does not have the expected format. No connection was made and no container was started.'
    fi
}

msg_install_code_conflict() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Die Option --install-code und ein Token (HONEYPOT_TOKEN oder --token-file) schließen sich aus.'
    else
        printf '%s' 'The option --install-code and a token (HONEYPOT_TOKEN or --token-file) are mutually exclusive.'
    fi
}

msg_invalid_code() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Der Code ist ungültig, abgelaufen oder bereits benutzt. Bitte kopieren Sie im Portal einen neuen Befehl. Es wurde kein Container gestartet.'
    else
        printf '%s' 'Error: The code is invalid, expired, or already used. Copy a new command in the portal. No container was started.'
    fi
}

msg_already_connected() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Dieser Honeypot ist bereits verbunden. Es wurde kein Container gestartet.'
    else
        printf '%s' 'Error: This honeypot is already connected. No container was started.'
    fi
}

msg_rate_limit() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Zu viele Versuche. Bitte warten Sie und starten Sie das Skript später erneut. Es wurde kein Container gestartet.'
    else
        printf '%s' 'Error: Too many attempts. Wait and run the installer again later. No container was started.'
    fi
}

msg_redeem_failed() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Der Installationscode konnte nicht eingelöst werden. Bitte prüfen Sie die Verbindung zu jarnis.io und starten Sie das Skript erneut. Es wurde kein Container gestartet.'
    else
        printf '%s' 'Error: The install code could not be redeemed. Check the connection to jarnis.io and run the installer again. No container was started.'
    fi
}

msg_bad_redeem_target() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Die konfigurierte Code-Tausch-Adresse ist nicht zulässig. Es wurde keine Verbindung aufgebaut und kein Container gestartet.'
    else
        printf '%s' 'Error: The configured install-code address is not allowed. No connection was made and no container was started.'
    fi
}

msg_no_curl_redeem() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: curl fehlt, daher kann der Installationscode nicht eingelöst werden. Es wurde kein Container gestartet.'
    else
        printf '%s' 'Error: curl is missing, so the install code cannot be redeemed. No container was started.'
    fi
}

msg_busy() {
    if [ "$LANG_CODE" = de ]; then
        printf 'Fehler: Diese Host-Ports sind belegt: %s. sshd und die Firewall wurden nicht verändert. Bitte wählen Sie andere Host-Ports.' "$1"
    else
        printf 'Error: These host ports are in use: %s. sshd and the firewall were not changed. Choose other host ports.' "$1"
    fi
}

msg_busy_choose() {
    if [ "$LANG_CODE" = de ]; then
        printf 'Diese Host-Ports sind belegt: %s. sshd und die Firewall wurden nicht verändert. Bitte [V]PS-Ports wählen (22, 23, 80, 443 und Mail statt 9022, 9023, 9080 usw.; Port 22 kollidiert mit sshd) oder eine [n]eue Liste eingeben.' "$1"
    else
        printf 'These host ports are in use: %s. sshd and the firewall were not changed. Choose [V]PS ports (22, 23, 80, 443 and mail instead of 9022, 9023, 9080 etc.; port 22 collides with sshd) or enter a [n]ew list.' "$1"
    fi
}

msg_no_port_tool() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Weder ss noch netstat ist verfügbar. Die Ports können nicht geprüft werden. Es wurde kein Container gestartet.'
    else
        printf '%s' 'Error: Neither ss nor netstat is available. Ports cannot be checked. No container was started.'
    fi
}

msg_divergent_offer() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Die Ports oder der Token weichen von der bestehenden Installation ab. Soll der Container neu erstellt werden? Das Volume jarnis-honeypot-state wird nicht gelöscht. [j/N]'
    else
        printf '%s' 'The ports or the token differ from the existing installation. Recreate the container? The volume jarnis-honeypot-state is kept. [y/N]'
    fi
}

msg_divergent() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Ports oder Token weichen von der bestehenden Installation ab. Es wurde nichts geändert. Bestätigen Sie die Änderung an einem Terminal oder übergeben Sie --replace. Das Volume jarnis-honeypot-state bleibt erhalten.'
    else
        printf '%s' 'Error: The ports or the token differ from the existing installation. Nothing was changed. Confirm the change on a terminal or pass --replace. The volume jarnis-honeypot-state was kept.'
    fi
}

msg_rejected() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: JARNIS hat den Token abgelehnt. Bitte erzeugen Sie im Portal einen neuen Token und starten Sie das Skript erneut. Ein von diesem Lauf erstellter Container wurde entfernt. Das Volume jarnis-honeypot-state bleibt erhalten.'
    else
        printf '%s' 'Error: JARNIS rejected the token. Create a new token in the portal and run the installer again. A container created by this run was removed. The volume jarnis-honeypot-state was kept.'
    fi
}

msg_waiting() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Der Sensor wartet auf einen gültigen Token. Es wurde kein Erfolg gemeldet. Ein von diesem Lauf erstellter Container wurde entfernt. Das Volume bleibt erhalten.'
    else
        printf '%s' 'Error: The sensor is waiting for a valid token. This is not success. A container created by this run was removed. The volume was kept.'
    fi
}

msg_not_running() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Der Container existiert, läuft aber nicht. Es wurde nichts geändert und nichts gelöscht. Starten Sie ihn nicht über dieses Skript, prüfen Sie docker ps.'
    else
        printf '%s' 'Error: The container exists but is not running. Nothing was changed and nothing was deleted. This installer will not start it; check docker ps.'
    fi
}

msg_unconfirmed() {
    if [ "$LANG_CODE" = de ]; then
        printf 'Fehler: JARNIS hat den Token innerhalb von %s Sekunden nicht bestätigt. Erfolg wird ohne diese Bestätigung nicht gemeldet. Es wurde nichts gelöscht. Bitte prüfen Sie die Erreichbarkeit von jarnis.io und starten Sie das Skript erneut.' "$CONNECT_TIMEOUT"
    else
        printf 'Error: JARNIS did not confirm the token within %s seconds. Success is not reported without that confirmation. Nothing was deleted. Check that this host can reach jarnis.io and run the installer again.' "$CONNECT_TIMEOUT"
    fi
}

msg_pull_failed() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Das Image konnte nicht geladen werden. Es wurde kein Container ersetzt oder neu gestartet. Das Volume wurde nicht gelöscht.'
    else
        printf '%s' 'Error: The image could not be pulled. No container was replaced or started. The volume was not deleted.'
    fi
}

msg_run_failed() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Der Container konnte nicht gestartet werden. Das Volume wurde nicht gelöscht. Bitte prüfen Sie docker ps.'
    else
        printf '%s' 'Error: The container could not be started. The volume was not deleted. Check docker ps.'
    fi
}

msg_env_write() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Die Token-Datei konnte nicht geschrieben werden. Es wurde kein Container gestartet.'
    else
        printf '%s' 'Error: The token file could not be written. No container was started.'
    fi
}

msg_env_symlink() {
    if [ "$LANG_CODE" = de ]; then
        printf '%s' 'Fehler: Der Pfad der Token-Datei ist ein Symlink und wird abgelehnt. Es wurde nichts geschrieben.'
    else
        printf '%s' 'Error: The token file path is a symlink and was refused. Nothing was written.'
    fi
}

msg_success() {
    _csv=$1
    _kind=$2
    if [ "$LANG_CODE" = de ]; then
        if [ "$_kind" = same ]; then
            printf 'Erfolg: Der JARNIS-Honeypot ist bereits eingerichtet; es wurde nichts geändert. Veröffentlichte Ports: %s. Nächster Schritt: im Portal prüfen, ob der Sensor online ist.' "$_csv"
        else
            printf 'Erfolg: Der JARNIS-Honeypot läuft und JARNIS hat den Token angenommen. Veröffentlichte Ports: %s. Nächster Schritt: im Portal prüfen, ob der Sensor online ist, und danach das Auto-Update einrichten.' "$_csv"
        fi
    else
        if [ "$_kind" = same ]; then
            printf 'Success: The JARNIS honeypot is already installed; nothing was changed. Published ports: %s. Next step: confirm in the portal that the sensor is online.' "$_csv"
        else
            printf 'Success: The JARNIS honeypot is running and JARNIS accepted the token. Published ports: %s. Next step: confirm in the portal that the sensor is online, then install the auto-update timer.' "$_csv"
        fi
    fi
}

prompt() {
    printf '%s\n' "$1" >&2
}

trim() {
    _t=$1
    _t=${_t#"${_t%%[![:space:]]*}"}
    _t=${_t%"${_t##*[![:space:]]}"}
    printf '%s' "$_t"
}

open_tty() {
    if [ "$TTY_OPENED" = 1 ]; then
        return 0
    fi
    if [ -n "${JARNIS_TTY:-}" ]; then
        if [ ! -r "${JARNIS_TTY}" ]; then
            return 1
        fi
        exec 3<"$JARNIS_TTY" || return 1
    else
        # dash aborts the shell on a failed exec redirection, even with ||.
        if ! (: </dev/tty) 2>/dev/null; then
            return 1
        fi
        exec 3</dev/tty || return 1
    fi
    TTY_OPENED=1
    return 0
}

read_line() {
    _line=
    IFS= read -r _line <&3 || _line=
    _line=$(printf '%s' "$_line" | tr -d '\r')
    REPLY=$(trim "$_line")
}

read_secret() {
    if ! stty -echo <&3 2>/dev/null; then
        result 1 "$(msg_stty_failed)"
    fi
    SECRET=
    IFS= read -r SECRET <&3 || SECRET=
    SECRET=$(printf '%s' "$SECRET" | tr -d '\r')
    SECRET=$(trim "$SECRET")
    stty echo <&3 2>/dev/null || true
    printf '\n' >&2
}

load_token_file() {
    if [ -z "$1" ] || [ -L "$1" ] || [ ! -f "$1" ] || [ ! -r "$1" ]; then
        result 1 "$(msg_token_file)"
    fi
    TOKEN=
    IFS= read -r TOKEN <"$1" || TOKEN=
    TOKEN=$(printf '%s' "$TOKEN" | tr -d '\r')
    TOKEN=$(trim "$TOKEN")
}

is_yes() {
    case "$1" in
        y|Y|j|J|ja|Ja|JA|yes|Yes|YES) return 0 ;;
        *) return 1 ;;
    esac
}

is_vps() {
    case "$1" in
        v|V|vps|VPS|Vps) return 0 ;;
        *) return 1 ;;
    esac
}

is_no() {
    case "$1" in
        n|N|nein|Nein|NEIN|no|No|NO) return 0 ;;
        *) return 1 ;;
    esac
}

valid_token() {
    _tok=$1
    case "$_tok" in
        hpt_*) ;;
        *) return 1 ;;
    esac
    case "$_tok" in
        *[!A-Za-z0-9._-]*) return 1 ;;
    esac
    case "$_tok" in
        *...) return 1 ;;
    esac
    _len=${#_tok}
    if [ "$_len" -lt 40 ] || [ "$_len" -gt 200 ]; then
        return 1
    fi
    return 0
}

# shellcheck disable=SC2086
port_csv() {
    _csv=
    _sep=
    for _pair in $1; do
        _h=${_pair%%:*}
        _csv="${_csv}${_sep}${_h}"
        _sep=', '
    done
    printf '%s' "$_csv"
}

validate_ports() {
    _p=$1
    [ -n "$_p" ] || result 1 "$(msg_bad_ports)"
    _hosts=' '
    _ctns=' '
    _n=0
    # shellcheck disable=SC2086
    for _pair in $_p; do
        case "$_pair" in
            *:*) ;;
            *) result 1 "$(msg_bad_ports)" ;;
        esac
        _h=${_pair%%:*}
        _c=${_pair#*:}
        case "$_c" in
            *:*) result 1 "$(msg_bad_ports)" ;;
        esac
        case "$_h" in
            ''|*[!0-9]*|0*) result 1 "$(msg_bad_ports)" ;;
        esac
        case "$_c" in
            ''|*[!0-9]*|0*) result 1 "$(msg_bad_ports)" ;;
        esac
        if [ "$_h" -lt 1 ] || [ "$_h" -gt 65535 ] || [ "$_c" -lt 1 ] || [ "$_c" -gt 65535 ]; then
            result 1 "$(msg_bad_ports)"
        fi
        case "$_hosts" in
            *" $_h "*) result 1 "$(msg_bad_ports)" ;;
        esac
        case "$_ctns" in
            *" $_c "*) result 1 "$(msg_bad_ports)" ;;
        esac
        _hosts="${_hosts}${_h} "
        _ctns="${_ctns}${_c} "
        _n=$((_n + 1))
    done
    if [ "$_n" -ne 11 ]; then
        result 1 "$(msg_bad_ports)"
    fi
    for _need in 22 23 80 443 25 587 465 143 993 110 995; do
        case "$_ctns" in
            *" $_need "*) ;;
            *) result 1 "$(msg_bad_ports)" ;;
        esac
    done
    PORTS=$_p
}

canon() {
    _c=$(sed -e '/^$/d' -e 's|/tcp$||' -e 's|/udp$||' | LC_ALL=C sort | tr '\n' ' ')
    printf '%s' "${_c% }"
}

classify_logs() {
    printf '%s\n' "$1" | awk '
        {
            line = $0
            sub(/^[0-9][0-9][0-9][0-9]\/[0-9][0-9]\/[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9] /, "", line)
            if (line ~ /^jarnis-hp config ok name=/) s = "accept"
            if (line ~ /^jarnis-hp config fetch: JARNIS rejected HONEYPOT_TOKEN/) s = "reject"
            if (line ~ /^jarnis-hp HONEYPOT_TOKEN rejected /) s = "reject"
            if (line ~ /^jarnis-hp waiting for HONEYPOT_TOKEN/) s = "waiting"
        }
        END { if (s == "") print "unknown"; else print s }
    '
}

wait_decision() {
    _i=0
    while [ "$_i" -lt "$CONNECT_TIMEOUT" ]; do
        _run=$(docker inspect --format '{{.State.Running}}' "$NAME" 2>/dev/null || printf '%s' missing)
        _run=$(printf '%s' "$_run" | tr -d '[:space:]')
        if [ "$_run" != true ]; then
            printf '%s' down
            return 0
        fi
        _logs=$(docker logs "$NAME" 2>&1 || true)
        _dec=$(classify_logs "$_logs")
        case "$_dec" in
            accept|reject|waiting)
                printf '%s' "$_dec"
                return 0
                ;;
        esac
        _i=$((_i + 1))
        if [ "$_i" -lt "$CONNECT_TIMEOUT" ]; then
            sleep 1
        fi
    done
    printf '%s' unknown
}

finish_decision() {
    _dec=$1
    _kind=$2
    case "$_dec" in
        accept)
            result 0 "$(msg_success "$(port_csv "$PORTS")" "$_kind")"
            ;;
        reject)
            if [ "$CREATED" = 1 ]; then
                docker rm -f "$NAME" >/dev/null 2>&1 || true
            fi
            result 1 "$(msg_rejected)"
            ;;
        waiting)
            if [ "$CREATED" = 1 ]; then
                docker rm -f "$NAME" >/dev/null 2>&1 || true
            fi
            result 1 "$(msg_waiting)"
            ;;
        down)
            result 1 "$(msg_not_running)"
            ;;
        *)
            result 1 "$(msg_unconfirmed)"
            ;;
    esac
}

ports_free() {
    _listen=
    if command -v ss >/dev/null 2>&1; then
        _listen=$(ss -ltn 2>/dev/null || true)
    elif command -v netstat >/dev/null 2>&1; then
        _listen=$(netstat -ltn 2>/dev/null || true)
    else
        result 1 "$(msg_no_port_tool)"
    fi
    BUSY_CSV=
    # shellcheck disable=SC2086
    for _pair in $PORTS; do
        _h=${_pair%%:*}
        case " $OURS " in
            *" $_h "*) continue ;;
        esac
        if printf '%s\n' "$_listen" | awk -v p="$_h" '
            BEGIN { e = 1 }
            {
                n = split($4, a, ":")
                port = a[n]
                gsub(/[^0-9]/, "", port)
                if (port == p && port != "") e = 0
            }
            END { exit e }
        '; then
            if [ -n "$BUSY_CSV" ]; then
                BUSY_CSV="$BUSY_CSV, $_h"
            else
                BUSY_CSV=$_h
            fi
        fi
    done
    if [ -n "$BUSY_CSV" ]; then
        return 1
    fi
    return 0
}

busy_is_port_22() {
    case " $BUSY_CSV " in
        *" 22 "*|*" 22,"*) return 0 ;;
        *) return 1 ;;
    esac
}

write_env() {
    _dir=$(dirname "$ENV_FILE")
    if [ -L "$ENV_FILE" ] || [ -L "$_dir" ]; then
        result 1 "$(msg_env_symlink)"
    fi
    if [ ! -d "$_dir" ]; then
        mkdir -p "$_dir" || result 1 "$(msg_env_write)"
    fi
    if [ -L "$_dir" ]; then
        result 1 "$(msg_env_symlink)"
    fi
    _tmp=$(mktemp "$_dir/.jarnis-env.XXXXXX") || result 1 "$(msg_env_write)"
    ENV_TMP=$_tmp
    printf 'HONEYPOT_TOKEN=%s\n' "$TOKEN" >"$_tmp" || result 1 "$(msg_env_write)"
    chmod 600 "$_tmp" || result 1 "$(msg_env_write)"
    mv -f "$_tmp" "$ENV_FILE" || result 1 "$(msg_env_write)"
    ENV_TMP=
    chmod 600 "$ENV_FILE" || result 1 "$(msg_env_write)"
}

run_container() {
    set -- \
        run -d --name "$NAME" \
        --restart unless-stopped \
        --memory 64m \
        --cpus 0.25 \
        --pids-limit 64 \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --tmpfs /tmp:size=8m,mode=1777 \
        --log-driver json-file \
        --log-opt max-size=10m \
        --log-opt max-file=3 \
        -v "$VOLUME:$STATE_DIR" \
        --env-file "$ENV_FILE"
    set -- "$@" --label com.jarnis.honeypot=1
    # shellcheck disable=SC2086
    for _pair in $PORTS; do
        set -- "$@" -p "$_pair"
    done
    set -- "$@" "$IMAGE"
    docker "$@" >/dev/null
}

install_docker() {
    if ! command -v curl >/dev/null 2>&1; then
        result 1 "$(msg_no_curl)"
    fi
    _dtmp=$(mktemp "${TMPDIR:-/tmp}/jarnis-docker-install.XXXXXX") || result 1 "$(msg_docker_install_failed)"
    if ! curl -fsSL "https://get.docker.com" -o "$_dtmp"; then
        rm -f "$_dtmp"
        result 1 "$(msg_docker_install_failed)"
    fi
    if ! /bin/sh "$_dtmp"; then
        rm -f "$_dtmp"
        result 1 "$(msg_docker_install_failed)"
    fi
    rm -f "$_dtmp"
}

ensure_docker() {
    if command -v docker >/dev/null 2>&1; then
        return 0
    fi
    if [ "$NO_DOCKER_INSTALL" = 1 ]; then
        if [ "$YES" = 1 ]; then
            result 1 "$(msg_docker_missing)"
        fi
        if ! open_tty; then
            result 1 "$(msg_docker_missing)"
        fi
        prompt "$(msg_docker_offer)"
        read_line
        if ! is_yes "$REPLY"; then
            result 1 "$(msg_docker_declined)"
        fi
    else
        prompt "$(msg_docker_auto)"
    fi
    install_docker
    if ! command -v docker >/dev/null 2>&1; then
        result 1 "$(msg_docker_still_missing)"
    fi
}

current_token() {
    _dump=$(docker inspect --format "$ENV_FMT" "$NAME" 2>/dev/null || true)
    printf '%s\n' "$_dump" | awk '
        BEGIN { FS = "=" }
        $1 == "HONEYPOT_TOKEN" {
            sub(/^[^=]*=/, "")
            print
            exit
        }
    '
}

valid_install_code() {
    _c=$1
    case "$_c" in
        hpi_*) ;;
        *) return 1 ;;
    esac
    _rest=${_c#hpi_}
    case "$_rest" in
        *[!A-Za-z0-9_-]*) return 1 ;;
    esac
    _len=${#_rest}
    if [ "$_len" -lt 16 ] || [ "$_len" -gt 128 ]; then
        return 1
    fi
    return 0
}

# Production always uses https://jarnis.io with the system trust store.
# JARNIS_INSTALL_CODE_URL is accepted only for https://127.0.0.1 or
# https://localhost, same path, and only together with a regular CA file
# (JARNIS_INSTALL_CODE_CA). Plain HTTP and any other host are refused, and
# the override does not fall back to the public CA store. A customer shell
# cannot point the code at a foreign host. The max-time override is ignored
# unless that loopback URL is active.
prepare_redeem_target() {
    REDEEM_URL='https://jarnis.io/api/honeypots/install-code.php'
    REDEEM_CA=
    REDEEM_MAX=30
    if [ -z "${JARNIS_INSTALL_CODE_URL:-}" ]; then
        return 0
    fi
    _u=$JARNIS_INSTALL_CODE_URL
    _port=
    _path=
    case "$_u" in
        https://127.0.0.1:*)
            _rest=${_u#https://127.0.0.1:}
            _port=${_rest%%/*}
            _path=${_rest#*/}
            ;;
        https://localhost:*)
            _rest=${_u#https://localhost:}
            _port=${_rest%%/*}
            _path=${_rest#*/}
            ;;
        https://127.0.0.1/*)
            _path=${_u#https://127.0.0.1/}
            ;;
        https://localhost/*)
            _path=${_u#https://localhost/}
            ;;
        *)
            return 1
            ;;
    esac
    if [ "$_path" != "api/honeypots/install-code.php" ]; then
        return 1
    fi
    if [ -n "$_port" ]; then
        case "$_port" in
            ''|*[!0-9]*|0*) return 1 ;;
        esac
        if [ "$_port" -gt 65535 ]; then
            return 1
        fi
    fi
    _ca=${JARNIS_INSTALL_CODE_CA:-}
    if [ -z "$_ca" ] || [ -L "$_ca" ] || [ ! -f "$_ca" ] || [ ! -r "$_ca" ]; then
        return 1
    fi
    REDEEM_URL=$_u
    REDEEM_CA=$_ca
    if [ -n "${JARNIS_INSTALL_CODE_MAX_TIME:-}" ]; then
        case "$JARNIS_INSTALL_CODE_MAX_TIME" in
            ''|*[!0-9]*|0*) ;;
            *)
                if [ "$JARNIS_INSTALL_CODE_MAX_TIME" -ge 1 ] && [ "$JARNIS_INSTALL_CODE_MAX_TIME" -le 30 ]; then
                    REDEEM_MAX=$JARNIS_INSTALL_CODE_MAX_TIME
                fi
                ;;
        esac
    fi
    return 0
}

json_string_field() {
    _file=$1
    _field=$2
    awk -v field="$_field" '
        {
            s = s $0 "\n"
        }
        END {
            key = "\"" field "\""
            i = index(s, key)
            if (i == 0) exit 1
            rest = substr(s, i + length(key))
            sub(/^[[:space:]]*:[[:space:]]*/, "", rest)
            if (substr(rest, 1, 1) != "\"") exit 1
            rest = substr(rest, 2)
            out = ""
            n = length(rest)
            ok = 0
            for (i = 1; i <= n; i++) {
                c = substr(rest, i, 1)
                if (c == "\"") { ok = 1; break }
                if (c == "\\" || c == "\n" || c == "\r") exit 1
                out = out c
            }
            if (ok != 1 || out == "") exit 1
            printf "%s", out
        }
    ' "$_file"
}

# curl is invoked with --data-binary @-. The body is written by the printf
# builtin (not an external argv) and piped in, so the code is not a curl
# argument and does not appear in the process list.
_redeem_curl() {
    if [ -n "$REDEEM_CA" ]; then
        curl \
            --silent \
            --show-error \
            --proto '=https' \
            --proto-redir '=https' \
            --tlsv1.2 \
            --http1.1 \
            --retry 0 \
            --connect-timeout 10 \
            --max-time "$REDEEM_MAX" \
            --request POST \
            --header 'Content-Type: application/json' \
            --data-binary @- \
            --output "$REDEEM_BODY" \
            --write-out '%{http_code}' \
            --cacert "$REDEEM_CA" \
            "$REDEEM_URL"
    else
        curl \
            --silent \
            --show-error \
            --proto '=https' \
            --proto-redir '=https' \
            --tlsv1.2 \
            --http1.1 \
            --retry 0 \
            --connect-timeout 10 \
            --max-time "$REDEEM_MAX" \
            --request POST \
            --header 'Content-Type: application/json' \
            --data-binary @- \
            --output "$REDEEM_BODY" \
            --write-out '%{http_code}' \
            "$REDEEM_URL"
    fi
}

redeem_install_code() {
    if ! command -v curl >/dev/null 2>&1; then
        result 1 "$(msg_no_curl_redeem)"
    fi
    if ! prepare_redeem_target; then
        result 1 "$(msg_bad_redeem_target)"
    fi
    REDEEM_BODY=$(mktemp "${TMPDIR:-/tmp}/jarnis-redeem.XXXXXX") || result 1 "$(msg_redeem_failed)"
    _payload=$(printf '{"code":"%s"}' "$INSTALL_CODE")
    _http=$(printf '%s' "$_payload" | _redeem_curl || printf '%s' '000')
    _http=$(printf '%s' "$_http" | tr -d '[:space:]')
    case "$_http" in
        200|404|409|429) ;;
        *)
            result 1 "$(msg_redeem_failed)"
            ;;
    esac
    if [ "$_http" = 429 ]; then
        result 1 "$(msg_rate_limit)"
    fi
    if [ "$_http" = 404 ]; then
        _err=$(json_string_field "$REDEEM_BODY" error || true)
        if [ "$_err" = invalid_code ]; then
            result 1 "$(msg_invalid_code)"
        fi
        result 1 "$(msg_redeem_failed)"
    fi
    if [ "$_http" = 409 ]; then
        _err=$(json_string_field "$REDEEM_BODY" error || true)
        if [ "$_err" = already_connected ]; then
            result 1 "$(msg_already_connected)"
        fi
        result 1 "$(msg_redeem_failed)"
    fi
    TOKEN=$(json_string_field "$REDEEM_BODY" apiToken || true)
    if ! valid_token "$TOKEN"; then
        TOKEN=
        result 1 "$(msg_redeem_failed)"
    fi
    rm -f "$REDEEM_BODY"
    REDEEM_BODY=
    unset _payload _http _err || true
    CODE_SPENT=1
}

remember_ours() {
    OURS=
    if ! docker inspect --format '{{.State.Running}}' "$NAME" >/dev/null 2>&1; then
        EXISTED=0
        return 0
    fi
    EXISTED=1
    _dump=$(docker inspect --format "$PORT_FMT" "$NAME" 2>/dev/null || true)
    # shellcheck disable=SC2086
    for _line in $_dump; do
        _line=${_line%%/*}
        OURS="$OURS ${_line%%:*}"
    done
}

# Standard ports are used without a question. If they are busy, a terminal
# may pick the VPS set or a new list once. --yes and a missing terminal keep
# the old abort that lists the busy ports. Our own published ports are in
# OURS and are not treated as busy.
maybe_reprompt_busy_defaults() {
    if [ "$PORTS_MODE" != default ] || [ "$YES" = 1 ]; then
        return 0
    fi
    if ports_free; then
        return 0
    fi
    if busy_is_port_22; then
        result 1 "$(msg_port22)"
    fi
    if ! open_tty; then
        result 1 "$(msg_busy "$BUSY_CSV")"
    fi
    prompt "$(msg_busy_choose "$BUSY_CSV")"
    read_line
    if is_vps "$REPLY"; then
        prompt "$(msg_vps_warn)"
        PORTS=$VPS_PORTS
        PORTS_MODE=vps
    elif is_no "$REPLY"; then
        prompt "$(msg_ports_enter)"
        read_line
        PORTS=$(printf '%s' "$REPLY" | tr ',' ' ')
        PORTS_MODE=list
    else
        result 1 "$(msg_bad_answer)"
    fi
    validate_ports "$PORTS"
    if ! ports_free; then
        if busy_is_port_22; then
            result 1 "$(msg_port22)"
        fi
        result 1 "$(msg_busy "$BUSY_CSV")"
    fi
}

# With an install code from the portal and no port option, pick the ports
# without a question: the usual port of each service where the host has it
# free, else the 9xxx port. An existing sensor keeps its host ports, unless
# it is an old one that publishes fewer than all eleven. Images before
# December 2026 used 8080 and 8443 inside the container.
auto_ports() {
    if [ "$EXISTED" = 1 ]; then
        _keep=$(docker inspect --format "$PORT_FMT" "$NAME" 2>/dev/null | sed -e 's|/.*$||' -e 's|:8080$|:80|' -e 's|:8443$|:443|' | tr '\n' ' ')
        _keep=$(trim "$_keep")
        _count=0
        for _pair in $_keep; do
            _count=$((_count + 1))
        done
        if [ "$_count" -eq 11 ]; then
            PORTS=$_keep
            return 0
        fi
    fi
    _picked=
    for _try in $VPS_PORTS; do
        PORTS=$_try
        if ! ports_free; then
            for _pair in $DEFAULT_PORTS; do
                if [ "${_pair#*:}" = "${_try#*:}" ]; then
                    PORTS=$_pair
                fi
            done
        fi
        _picked="$_picked $PORTS"
    done
    PORTS=${_picked# }
    BUSY_CSV=
}

# --- arguments --------------------------------------------------------------

# Everything below runs from main, called on the last line. A download that
# breaks off in "curl | sh" therefore starts nothing, and no child process
# can read the rest of the script from stdin.
main() {

if [ -n "${LC_ALL:-}" ]; then
    pick_lang "$LC_ALL" || true
elif [ -n "${LANG:-}" ]; then
    pick_lang "$LANG" || true
fi

WANT_HELP=0
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            WANT_HELP=1
            shift
            ;;
        --yes|-y)
            YES=1
            shift
            ;;
        --replace)
            REPLACE=1
            shift
            ;;
        --lang)
            if [ $# -lt 2 ]; then
                bi_usage "Die Option --lang braucht einen Wert (de oder en)." "Option --lang needs a value (de or en)."
            fi
            if ! pick_lang "$2"; then
                bi_usage "Unbekannte Sprache. Erlaubt sind de und en." "Unknown language. Use de or en."
            fi
            shift 2
            ;;
        --vps)
            VPS=1
            shift
            ;;
        --ports)
            if [ $# -lt 2 ]; then
                bi_usage "Die Option --ports braucht eine Portliste." "Option --ports needs a port list."
            fi
            PORTS_ARG=$2
            shift 2
            ;;
        --install-code)
            if [ $# -lt 2 ] || [ -z "$2" ]; then
                bi_usage "Die Option --install-code braucht einen Code." "Option --install-code needs a code."
            fi
            INSTALL_CODE=$2
            shift 2
            ;;
        --install-code=*)
            INSTALL_CODE=${1#--install-code=}
            if [ -z "$INSTALL_CODE" ]; then
                bi_usage "Die Option --install-code braucht einen Code." "Option --install-code needs a code."
            fi
            shift
            ;;
        --no-docker-install)
            NO_DOCKER_INSTALL=1
            shift
            ;;
        --token-file)
            if [ $# -lt 2 ] || [ -z "$2" ]; then
                bi_usage "Die Option --token-file braucht einen Dateipfad." "Option --token-file needs a file path."
            fi
            TOKEN_FILE=$2
            shift 2
            ;;
        --token-file=*)
            TOKEN_FILE=${1#--token-file=}
            if [ -z "$TOKEN_FILE" ]; then
                bi_usage "Die Option --token-file braucht einen Dateipfad." "Option --token-file needs a file path."
            fi
            shift
            ;;
        --token|--token=*)
            bi_usage "$(msg_token_flag)" "$(msg_token_flag)"
            ;;
        --image)
            if [ $# -lt 2 ]; then
                bi_usage "Die Option --image braucht einen Namen." "Option --image needs a name."
            fi
            IMAGE=$2
            shift 2
            ;;
        --connect-timeout)
            if [ $# -lt 2 ]; then
                bi_usage "Die Option --connect-timeout braucht eine Sekundenzahl." "Option --connect-timeout needs a number of seconds."
            fi
            CONNECT_TIMEOUT=$2
            shift 2
            ;;
        --)
            shift
            if [ $# -gt 0 ]; then
                bi_usage "Unerwartetes Argument." "Unexpected argument."
            fi
            break
            ;;
        -*)
            bi_usage "Unbekannte Option: $1." "Unknown option: $1."
            ;;
        hpi_*)
            if [ -n "$INSTALL_CODE" ]; then
                bi_usage "Unerwartetes Argument." "Unexpected argument."
            fi
            INSTALL_CODE=$1
            shift
            ;;
        *)
            bi_usage "Unerwartetes Argument." "Unexpected argument."
            ;;
    esac
done

if [ "$WANT_HELP" = 1 ]; then
    unset HONEYPOT_TOKEN || true
    usage
    exit 0
fi

if [ -n "$INSTALL_CODE" ] && { [ -n "$TOKEN_FILE" ] || [ -n "${HONEYPOT_TOKEN:-}" ]; }; then
    bi_usage "$(msg_install_code_conflict)" "$(msg_install_code_conflict)"
fi
if [ -n "$INSTALL_CODE" ] && ! valid_install_code "$INSTALL_CODE"; then
    result 1 "$(msg_bad_install_code)"
fi
if [ -n "$TOKEN_FILE" ]; then
    load_token_file "$TOKEN_FILE"
elif [ -z "$TOKEN" ] && [ -n "${HONEYPOT_TOKEN:-}" ]; then
    TOKEN=$HONEYPOT_TOKEN
fi
unset HONEYPOT_TOKEN || true

case "$CONNECT_TIMEOUT" in
    ''|*[!0-9]*|0*)
        bi_usage "Die Wartezeit muss eine ganze Zahl von 1 bis 120 sein." "The timeout must be an integer from 1 to 120."
        ;;
esac
if [ "$CONNECT_TIMEOUT" -lt 1 ] || [ "$CONNECT_TIMEOUT" -gt 120 ]; then
    bi_usage "Die Wartezeit muss eine ganze Zahl von 1 bis 120 sein." "The timeout must be an integer from 1 to 120."
fi

case "$IMAGE" in
    jarnis/honeypot|jarnis/honeypot:*|jarnis/honeypot@*|docker.io/jarnis/honeypot|docker.io/jarnis/honeypot:*|docker.io/jarnis/honeypot@*)
        ;;
    *)
        bi_usage "Das Image muss jarnis/honeypot auf Docker Hub sein." "The image must be jarnis/honeypot on Docker Hub."
        ;;
esac
case "$IMAGE" in
    *[!A-Za-z0-9._:/@-]*)
        bi_usage "Der Image-Name enthält ungültige Zeichen." "The image name contains invalid characters."
        ;;
esac

if [ "$VPS" = 1 ] && [ -n "$PORTS_ARG" ]; then
    bi_usage "Die Optionen --vps und --ports schließen sich aus." "The options --vps and --ports are mutually exclusive."
fi

HAS_ACTION=0
if [ "$YES" = 1 ] || [ -n "$PORTS_ARG" ] || [ "$REPLACE" = 1 ] || [ "$VPS" = 1 ] || [ -n "$TOKEN_FILE" ] || [ -n "$INSTALL_CODE" ]; then
    HAS_ACTION=1
fi
NEED_TTY=0
if [ -z "$TOKEN" ] && [ -z "$INSTALL_CODE" ] && [ "$YES" != 1 ]; then
    NEED_TTY=1
fi
if [ "$NEED_TTY" = 1 ]; then
    if ! open_tty; then
        if [ "$HAS_ACTION" = 1 ] && [ -z "$TOKEN" ]; then
            result 1 "$(msg_missing_token)"
        fi
        result 1 "$(msg_notty)"
    fi
fi

_uid=$(id -u)
if [ "$_uid" != 0 ]; then
    result 1 "$(msg_root)"
fi

_os=$(uname -s)
_arch=$(uname -m)
case "$_os" in
    Linux) ;;
    *) result 1 "$(msg_os "$_os" "$_arch")" ;;
esac
case "$_arch" in
    x86_64|amd64|aarch64|arm64|armv7l|armv7) ;;
    *) result 1 "$(msg_os "$_os" "$_arch")" ;;
esac

ensure_docker
if ! docker info >/dev/null 2>&1; then
    result 1 "$(msg_docker_down)"
fi

if [ -n "$PORTS_ARG" ]; then
    PORTS=$(printf '%s' "$PORTS_ARG" | tr ',' ' ')
    PORTS_MODE=arg
elif [ "$VPS" = 1 ]; then
    prompt "$(msg_vps_warn)"
    PORTS=$VPS_PORTS
    PORTS_MODE=vps
elif [ -n "$INSTALL_CODE" ]; then
    remember_ours
    auto_ports
    PORTS_MODE=auto
else
    PORTS=$DEFAULT_PORTS
    PORTS_MODE=default
fi
validate_ports "$PORTS"
remember_ours
maybe_reprompt_busy_defaults

if [ -z "$INSTALL_CODE" ] && [ -z "$TOKEN" ]; then
    if [ "$YES" = 1 ] || ! open_tty; then
        result 1 "$(msg_missing_token)"
    fi
    prompt "$(msg_token_prompt)"
    read_secret
    TOKEN=$SECRET
    unset SECRET || true
fi

if docker inspect --format '{{.State.Running}}' "$NAME" >/dev/null 2>&1; then
    EXISTED=1
fi

# The portal rotates the token when a code is redeemed, so an existing
# container is always stale — matching ports included. Ask before the
# redeem. Declining, or --yes without --replace, leaves the code unused.
# A yes always recreates the container; the old token is no longer valid.
if [ "$EXISTED" = 1 ] && [ -n "$INSTALL_CODE" ] && [ "$REPLACE" != 1 ]; then
    if [ "$YES" = 1 ] || ! open_tty; then
        result 1 "$(msg_divergent)"
    fi
    prompt "$(msg_divergent_offer)"
    read_line
    if ! is_yes "$REPLY"; then
        result 1 "$(msg_divergent)"
    fi
    REPLACE_CONFIRMED=1
fi

if [ -n "$INSTALL_CODE" ]; then
    redeem_install_code
fi
if [ -z "$TOKEN" ]; then
    result 1 "$(msg_missing_token)"
fi
if ! valid_token "$TOKEN"; then
    result 1 "$(msg_bad_token)"
fi

if [ "$EXISTED" = 1 ]; then
    _dump=$(docker inspect --format "$PORT_FMT" "$NAME" 2>/dev/null || true)
    _have=$(printf '%s\n' "$_dump" | canon)
    # shellcheck disable=SC2086
    _want=$(printf '%s\n' $PORTS | canon)
    CUR=$(current_token)
    _run=$(docker inspect --format '{{.State.Running}}' "$NAME" 2>/dev/null || printf '%s' missing)
    _run=$(printf '%s' "$_run" | tr -d '[:space:]')
    # A redeemed code always yields a new token. Do not keep the old
    # container, even when the returned token string happens to match.
    if [ -z "$INSTALL_CODE" ] && [ "$_have" = "$_want" ] && [ "$CUR" = "$TOKEN" ]; then
        if [ "$_run" != true ]; then
            result 1 "$(msg_not_running)"
        fi
        finish_decision "$(wait_decision)" same
    fi
    # --yes accepts defaults; it does not allow replacing an existing
    # sensor. That needs an explicit --replace or a yes on the prompt.
    if [ "$REPLACE" != 1 ] && [ "$REPLACE_CONFIRMED" != 1 ]; then
        if [ "$YES" = 1 ] || ! open_tty; then
            result 1 "$(msg_divergent)"
        fi
        prompt "$(msg_divergent_offer)"
        read_line
        if ! is_yes "$REPLY"; then
            result 1 "$(msg_divergent)"
        fi
    fi
    OURS=
    for _line in $_dump; do
        _line=${_line%%/*}
        OURS="$OURS ${_line%%:*}"
    done
fi

if ! ports_free; then
    if busy_is_port_22; then
        result 1 "$(msg_port22)"
    fi
    result 1 "$(msg_busy "$BUSY_CSV")"
fi

if ! docker pull "$IMAGE" >/dev/null; then
    result 1 "$(msg_pull_failed)"
fi

write_env

if [ "$EXISTED" = 1 ]; then
    if ! docker rm -f "$NAME" >/dev/null 2>&1; then
        result 1 "$(msg_run_failed)"
    fi
fi

if ! run_container; then
    result 1 "$(msg_run_failed)"
fi
CREATED=1
finish_decision "$(wait_decision)" new
}

main "$@"
