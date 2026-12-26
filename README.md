# JARNIS honeypot

Capture-only SSH, Telnet and HTTP. Attackers never get a shell or a cookie.
Credentials go to [jarnis.io](https://jarnis.io) over HTTPS.

**Full install guide:** https://jarnis.io/guides/self-hosted-honeypot.html

## Quick start (Docker Hub)

1. In [jarnis.io](https://jarnis.io) → **Honeypots** create a sensor and copy the full `hpt_…` token **once** (~52 characters from the create/rotate modal — not a truncated prefix).
2. Run:

```bash
docker pull jarnis/honeypot:latest
docker run -d --name jarnis-honeypot --restart unless-stopped \
  --memory 64m --cpus 0.25 --pids-limit 64 \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:size=8m,mode=1777 \
  -v jarnis-honeypot-state:/var/lib/jarnis-honeypot \
  -e HONEYPOT_TOKEN=hpt_… \
  -p 22:22 -p 23:23 -p 80:80 \
  jarnis/honeypot:latest
```

Live sensor uses ~6 MB RAM. A 64 MB limit leaves room for other services without a 20× over-reserve.

**Before you run it:** move the host's own sshd off port 22 (for example to 2222) and confirm a login on the new port — the decoy takes 22. Published ports bind on all interfaces (`0.0.0.0` / `[::]`) on purpose: the honeypot must be reachable from the internet. Docker-published ports **bypass ufw** (Docker writes its own iptables rules), so `ufw deny 22` does not hide the decoy — and do not publish anything else from this host you would not expose. See [Ports and firewall](#ports-and-firewall).

The named volume `jarnis-honeypot-state` holds the SSH host key (`/var/lib/jarnis-honeypot/ssh_host_ecdsa`) and the last good config (`config.json`, see [Startup and offline behaviour](#startup-and-offline-behaviour)). Without it the key is regenerated on every recreate (the root filesystem is read-only), and a changing fingerprint is an easy honeypot tell. Keep the volume when you recreate or update the container. With compose the volume name can be overridden with `HONEYPOT_VOLUME` (in `.env` or the environment). The default is still `jarnis-honeypot-state`, so existing installs keep their volume; set it only for a second instance or to reuse an existing volume under another name, e.g. `HONEYPOT_VOLUME=jarnis-honeypot-state-b docker compose -p hp-b up -d`.

3. Check: `ssh user@HOST` fails, `curl http://HOST/` shows the login page, the attempt appears on the dashboard.
4. Install the host auto-update timer (the container cannot pull images itself). See [Auto-update](#auto-update-ghcr-default-docker-hub-still-allowed) or https://jarnis.io/guides/honeypot-auto-update.html

Short form with the one-time code from the portal (valid for 30 minutes, works once). The sensor exchanges it for its token on the first start and keeps the token on the state volume (`enroll.json`, mode 0600), so keep the volume:

```sh
docker run -d --name jarnis-honeypot --restart unless-stopped --cap-drop ALL \
  -v jarnis-honeypot-state:/var/lib/jarnis-honeypot \
  -p 9022:22 -p 23:23 -p 80:80 -p 443:443 \
  -p 25:25 -p 465:465 -p 587:587 -p 110:110 -p 995:995 -p 143:143 -p 993:993 \
  -e HONEYPOT_CODE=hpi_… jarnis/honeypot
```

Only **one** environment variable is required. In the app, `${HONEYPOT_TOKEN}` is a placeholder — paste the real secret into `-e HONEYPOT_TOKEN=…`.

Image on Docker Hub: https://hub.docker.com/r/jarnis/honeypot

## Install guides

### One-command installer

`scripts/jarnis-honeypot-install.sh` is standalone: running it does not read any other file from this repository. The website package (not this commit) will serve the same file at `https://jarnis.io/guides/jarnis-honeypot-install.sh` with a SHA-256 in the guide. Do not put that sum here. Download, check the sum from the guide against the copy of this file on GitHub, then run:

```bash
d=$(mktemp -d) && cd "$d"
curl -fsSL -o jarnis-honeypot-install.sh "https://jarnis.io/guides/jarnis-honeypot-install.sh"
# Put the SHA-256 line from the guide into SHA256SUMS, then:
sha256sum -c SHA256SUMS
sh jarnis-honeypot-install.sh
```

With a portal code the short form is one line. The code can be passed without an option, and the script then picks the ports itself: the usual port of each service (22, 23, 80, 443 and the mail ports) where the host has it free, else the 9xxx port (9022, 9080, …). An existing sensor keeps its ports. `--vps` and `--ports` still override this.

```sh
curl -fsSL https://jarnis.io/guides/jarnis-honeypot-install.sh | sudo sh -s -- hpi_…
```

From a clone, `sh scripts/jarnis-honeypot-install.sh` is the same script. Without an install code and with no `--ports` and no `--vps` it publishes the standard ports without asking: 9022:22, 9023:23, 9080:80, 9443:443, 9025:25, 9587:587, 9465:465, 9143:143, 9993:993, 9110:110, 9995:995. `--vps` selects the usual port of each service instead (22, 23, 80, 443, 25, 587, 465, 143, 993, 110, 995). Port 22 collides with sshd. Move sshd first (change the port in `sshd_config`, open the firewall for the new port, reload sshd, test the new connection, and only then close the old one). If port 22 is already in use, the installer stops and starts nothing. If the standard ports are in use, it prints them and, on a terminal, asks for the VPS set or a new list; without a terminal it stops and lists the busy ports. It never changes sshd, `sshd_config`, or the firewall.

If Docker is missing, the installer runs the official script from `https://get.docker.com` without asking, and says so in one line. `--no-docker-install` restores the previous question, or a stop when there is no terminal or `--yes` is set. A failed install stops with an error and does not start a container.

The `hpt_…` token is read with echo off. If `stty -echo` fails, the script stops and does not read the token visibly. German (Sie) or English follows `LANG` / `LC_ALL`, or `--lang de|en`. Prompts come from `/dev/tty`, so a piped download still works. `--install-code` takes a one-time portal code (`hpi_…`) instead of that prompt. The script redeems it with HTTPS `POST` `https://jarnis.io/api/honeypots/install-code.php` and then treats the returned token like one that was typed. If a container is already installed, that replace question comes first, including when the ports match: the portal rotates the token, so the running container would keep an invalid token if it were left in place. Declining, or `--yes` without `--replace`, does not redeem the code. A yes redeems and recreates the container. If a later step fails (image pull, container start, or another abort), the error says the code has been used and to get a new one in the portal. It does not say that nothing changed. The code is sent to curl on standard input, not as a curl argument. Do not combine `--install-code` with `HONEYPOT_TOKEN` or `--token-file`.

Non-interactive (the token stays in the environment, not on the command line):

```bash
sh jarnis-honeypot-install.sh --yes
```

Set `HONEYPOT_TOKEN` in the environment before that command, pass `--token-file` with a file that holds the token on its first line, or pass `--install-code`. `--token` is rejected: a value there would be visible in the process list, and the error does not repeat it. Docker receives the token only through `--env-file` (`/root/jarnis-honeypot.env`, mode 600). A second run with the same token and ports does not recreate the container and does not delete the volume `jarnis-honeypot-state`. Different ports or a different token need a confirmation or `--replace`. Without a terminal and without a token it stops. Run it as root; if you are not root, the script stops and tells you to start it with sudo.

### Docker (Hub)

```bash
docker pull jarnis/honeypot:latest
docker run -d --name jarnis-honeypot --restart unless-stopped \
  --memory 64m --cpus 0.25 --pids-limit 64 \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:size=8m,mode=1777 \
  -v jarnis-honeypot-state:/var/lib/jarnis-honeypot \
  -e HONEYPOT_TOKEN=hpt_… \
  -p 22:22 -p 23:23 -p 80:80 \
  jarnis/honeypot:latest
```

Leave the start command empty. The image entrypoint is `/jarnis-honeypot`.

### Docker (GHCR — CI publish and release pointer)

```bash
docker pull ghcr.io/j-a-r-n-i-s/honeypot:latest
docker run -d --name jarnis-honeypot --restart unless-stopped \
  --memory 64m --cpus 0.25 --pids-limit 64 \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:size=8m,mode=1777 \
  -v jarnis-honeypot-state:/var/lib/jarnis-honeypot \
  -e HONEYPOT_TOKEN=hpt_… \
  -p 22:22 -p 23:23 -p 80:80 \
  ghcr.io/j-a-r-n-i-s/honeypot:latest
```

### Docker Compose

```bash
cp examples/env.example .env   # set HONEYPOT_TOKEN
docker compose up -d
```

### Binary (no Docker)

```bash
go build -o jarnis-honeypot ./cmd/jarnis-honeypot
HONEYPOT_TOKEN=hpt_… ./jarnis-honeypot
```

Needs bind rights for :22 / :23 (root or `cap_net_bind_service`).

## Environment

| Variable | Required | Default |
|----------|----------|---------|
| `HONEYPOT_TOKEN` | **yes**, or `HONEYPOT_CODE` | full `hpt_…` from create/rotate |
| `HONEYPOT_CODE` | no | one-time `hpi_…` code from the portal, used when no token is set |
| `SSH_CONTAINER_PORT` | no | `22` |
| `TELNET_CONTAINER_PORT` | no | `23` |
| `HTTP_CONTAINER_PORT` | no | `80` |
| `HTTPS_CONTAINER_PORT` | no | `443` (self-signed certificate in the state volume, `tls.pem`) |
| `SMTP_CONTAINER_PORT` / `SUBMISSION_CONTAINER_PORT` / `SMTPS_CONTAINER_PORT` | no | `25` / `587` / `465` |
| `IMAP_CONTAINER_PORT` / `IMAPS_CONTAINER_PORT` | no | `143` / `993` |
| `POP3_CONTAINER_PORT` / `POP3S_CONTAINER_PORT` | no | `110` / `995` |
| `MAIL_SERVICES` | no | on (`off` skips all mail ports) |
| `MAIL_HOSTNAME` | no | `mail` (SMTP greeting and certificate name) |
| `SSH_SERVER_VERSION` | no | per-install pick, see [SSH identification string](#ssh-identification-string) |
| `CONFIG_CACHE_PATH` | no | `/var/lib/jarnis-honeypot/config.json` (`off` disables the cache) |
| `JARNIS_API_FALLBACK_IP` | no | `<server-ip>` (`off` disables), see [Startup and offline behaviour](#startup-and-offline-behaviour) |

API URL, honeypot ID and poll interval come from JARNIS — do not set them on the container.

Port changes need a recreate. Banner and design changes apply on the next poll (default 5 minutes).

## Startup and offline behaviour

1. The last good config is loaded from the cache (`/var/lib/jarnis-honeypot/config.json`), if present.
2. All listeners (SSH, Telnet, HTTP) are opened **before** the sensor talks to the JARNIS API, so the ports are up even when the API is slow or unreachable.
3. The config is fetched. On failure the sensor keeps running on the cached config (or the built-in defaults on first start) and retries after 5 s, 10 s, 30 s, 60 s, then every 60 s. If JARNIS rejects the token (HTTP 401/403) that is not transient: the log says so (check `HONEYPOT_TOKEN`) and the sensor retries only every ~15 minutes. Once a fetch works it polls at the interval set in JARNIS (default 5 minutes, allowed 30 s – 24 h). Only a response with `ok: true` and a honeypot ID is used. Every wait is randomised by ±20 % so sensors do not reconnect in lockstep.

**Config cache.** Every successful fetch whose content changed is written to the cache atomically (temp file + rename, fsync) with mode `0600` in a `0700` directory; a looser mode found at startup is tightened to `0600`. The cache contains only the sensor config from JARNIS: name, status, poll interval, per-service ports, banners, SSH identification override and HTTP designs (HTML/CSS). It does **not** contain the honeypot ID (the sensor identity always comes from a live fetch, so a state volume reused with a new token cannot pin an old ID), `HONEYPOT_TOKEN` or captured credentials. It lives on the state volume next to the SSH host key; without the volume the sensor still runs but cannot cache (logged once, and again only after the cache became writable and failed anew).

**API address.** The API is reached as `https://jarnis.io/api` by normal DNS. Only if resolving or connecting by name fails is the fallback IP `<server-ip>` dialed (for networks whose firewall blocks public DNS). TLS is still verified against `jarnis.io`, so the fallback cannot redirect traffic to anyone else — a stale IP only makes the fallback fail. Set `JARNIS_API_FALLBACK_IP` to another IP, or to `off` to disable the fallback.

## SSH identification string

The SSH decoy sends its identification string (`SSH-2.0-…`) immediately after the TCP connect, before it reads anything from the client — like a real sshd, so banner grabbers that wait for the server see it at once.

Which string is sent, first match wins:

1. `SSH_SERVER_VERSION` (env), e.g. `SSH_SERVER_VERSION="SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"`
2. `services.ssh.serverVersion` from the JARNIS config (optional)
3. Per-install default: one of a small list of stock OpenSSH strings of supported Ubuntu (22.04, 24.04, 26.04) and Debian (12, 13) releases, e.g. `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.19`. The choice is an HMAC-SHA256 keyed with the **private** SSH host key, so it cannot be recomputed from anything a scanner sees (the public key and this repository are public). The key is on the state volume, so the string stays the same across restarts and updates of one install and differs between installs — JARNIS sensors do not all share one banner.

The value must be `SSH-2.0-<software>[ <comment>]`, printable ASCII, at most 253 characters, no `-` in `<software>`; anything else is logged and ignored. The chosen string is logged at startup (`ssh listen … ident "…"`). Note: this changes the banner only; the key-exchange algorithm list is still that of Go's SSH library.

## Ports and firewall

### Optional decoys: HTTPS and mail

The container also listens for HTTPS (443) and mail: SMTP (25, 587, 465), IMAP (143, 993) and POP3 (110, 995). They are capture-only like the rest: every login is recorded and rejected, nothing is relayed, stored or delivered. Publish the ones the host should offer, for example:

```bash
  -p 443:443 -p 25:25 -p 587:587 -p 465:465 -p 143:143 -p 993:993 -p 110:110 -p 995:995
```

Mail logins use e-mail addresses, so these ports feed JARNIS domain alerts. HTTPS catches exploit scans that never use plain HTTP (VPN gateways, firewalls, mail servers). Existing installs keep their ports on auto-update; the new ports take effect when the container is created with them.


- `-p 22:22 -p 23:23 -p 80:80` binds on `0.0.0.0` (and `[::]`). That is intended: scanners on the internet must reach the decoy. Do not bind to `127.0.0.1`.
- Move the host sshd off 22 **before** starting the container (keep the old port until a login on the new one works). On Ubuntu 24.04+ that means the `ssh.socket` drop-in, see the [install guide](https://jarnis.io/guides/self-hosted-honeypot.html).
- Docker-published ports bypass ufw. ufw rules on the host do not restrict them; filter in the provider firewall or the `DOCKER-USER` iptables chain if you need to.

## Container hardening

The recommended flags: `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--pids-limit 64`, `--cpus 0.25`, `--memory 64m`, `--tmpfs /tmp:size=8m,mode=1777`, plus the state volume on `/var/lib/jarnis-honeypot`. The sensor runs as root inside the container, but with no capabilities at all (no `CAP_DAC_OVERRIDE`, `CAP_CHOWN`, `CAP_FOWNER`), so it can only write the state directory because it owns it: the image creates `/var/lib/jarnis-honeypot` as `root:root 0700` and Docker copies that owner and mode into a new named volume. If you use a bind mount instead, make the host directory `root:root` with mode `0700` (`install -d -o root -g root -m 700 /srv/jarnis-honeypot`); a directory owned by another user makes the host key ephemeral and disables the config cache (both logged). The sensor binds 22/23 inside the container without `CAP_NET_BIND_SERVICE` only because Docker sets `net.ipv4.ip_unprivileged_port_start=0` in the container's network namespace (default for bridge networks since Docker 20.10). With `--network host`, or a runtime that does not set this sysctl, binding 22/23 fails under `--cap-drop ALL`. `docker-compose.yml` uses the same settings; the host updater enforces them on every recreate.

## Health check

The image has a Docker `HEALTHCHECK` (`/jarnis-honeypot healthcheck`, every 30s, timeout 5s, start period 60s, 3 retries). It never connects to the decoy ports, because a self-probe would be captured and reported to JARNIS as an attack from 127.0.0.1. Instead the sensor writes a heartbeat file, `/tmp/jarnis-honeypot.health`, on the `/tmp` tmpfs every 15s. The healthcheck only reads that file.

| State | `docker inspect --format '{{.State.Health.Status}}'` |
|---|---|
| SSH, Telnet and HTTP listeners all accepting (serve loop in `Accept()`, or back in it within 30s) | `healthy` (`healthy: serving`) |
| A listener closed, failed, or its serve loop is stuck | heartbeat stops → `unhealthy` after at most ~90s + 3 retries |
| Process hung or crashed | heartbeat goes stale → `unhealthy` (crashes also exit the container) |
| **Waiting for a valid `HONEYPOT_TOKEN`** (missing/too short, or JARNIS answers 401/403), up to `JARNIS_TOKEN_WAIT_MAX` (default `24h`) | `healthy`; health log: *healthy (process alive) but waiting for a valid HONEYPOT_TOKEN for … of max 24h* |
| Still waiting after `JARNIS_TOKEN_WAIT_MAX` | `unhealthy`; health log: *waiting for a valid HONEYPOT_TOKEN for 25h… (limit JARNIS_TOKEN_WAIT_MAX=24h)* |

**When does "waiting for token" apply?**
- No usable `HONEYPOT_TOKEN` in the environment: from start, before any decoy port opens.
- The token never worked: from the first 401/403 on the config fetch or credential check-in.
- The token worked and was then revoked or rotated: after **12 consecutive** 401/403 answers (`AuthFailThreshold`, the same as the per-event retry limit of the backhaul queue). From then on the heartbeat no longer counts as `serving`, and the 24 h limit runs from the first rejection of the streak. Network errors and 5xx neither count toward nor reset the streak; any accepted request ends the waiting state.

Retries keep their back-off. After a 401/403 the config fetch and the credential check-in wait `AuthRetryDelay` (15 min, ±20 % jitter), so a revoked token never becomes a tight 401 loop.

**Why healthy first, then unhealthy?** Tools such as `willfarrell/autoheal`, or orchestrators that restart unhealthy containers, would restart-loop a sensor whose token is missing if that counted as unhealthy right away. A restart cannot supply an environment variable or un-revoke a token. A sensor stuck for a day must still become visible, though, so after `JARNIS_TOKEN_WAIT_MAX` it turns unhealthy. Set e.g. `-e JARNIS_TOKEN_WAIT_MAX=6h` for a shorter limit; an invalid value falls back to 24h with a warning in the health log. Where to look:
- `docker logs jarnis-honeypot`: `waiting for HONEYPOT_TOKEN` or `HONEYPOT_TOKEN rejected 12× in a row`.
- `docker inspect --format '{{json .State.Health.Log}}' jarnis-honeypot` shows the waiting message with the elapsed time.
- In the JARNIS app the sensor never comes online, or goes offline.

**Upstream reachability is ignored on purpose.** The healthcheck only says whether the decoy listeners accept, not whether jarnis.io answers. A jarnis.io or network outage must not make the container unhealthy, because autoheal would then restart every sensor in a loop exactly when the API is down, and a restart doesn't fix the network. During an outage the sensor keeps serving from the cached config, and captured events are queued (bounded: 500 events, 12 tries each) and retried with back-off. Auth problems (missing, revoked or rotated token) are the exception: they are covered by the waiting-token rule above (healthy for up to `JARNIS_TOKEN_WAIT_MAX`, default 24h, then unhealthy).

**Testing "unhealthy" by hand.** Don't use `docker exec <ctr> kill -STOP 1`: the sensor is PID 1 of the container's PID namespace, and the kernel ignores SIGSTOP/SIGKILL sent to it from inside that namespace, so nothing happens. Freeze the process from the host instead:
```bash
docker pause jarnis-honeypot            # or: kill -STOP "$(docker inspect -f '{{.State.Pid}}' jarnis-honeypot)"
# heartbeat goes stale; measured on staging: unhealthy after ~155 s ("heartbeat stale")
docker unpause jarnis-honeypot          # or: kill -CONT <same pid>
```

If you run autoheal, keep its default `AUTOHEAL_START_PERIOD` at or above the image's 60s start period, so a slow first start isn't restarted.

## Logging

The sensor writes one line per HTTP request, SSH or Telnet login attempt (passwords are never logged; usernames are clipped to 64 characters). Cap the container log so a busy decoy can't fill the disk:

```bash
docker run … --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 … jarnis/honeypot:latest
```

`docker-compose.yml` sets the same (`logging:` block). The host updater (`jarnis-honeypot-update.sh`) carries the log driver and options over to the recreated container.

## Multiple instances on one host

Give every instance its own container name, host ports **and state volume** — two sensors sharing one volume would share one SSH host key (and race on first start):

```bash
docker run -d --name jarnis-honeypot-b --restart unless-stopped \
  --memory 64m --cpus 0.25 --pids-limit 64 \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:size=8m,mode=1777 \
  -v jarnis-honeypot-state-b:/var/lib/jarnis-honeypot \
  -e HONEYPOT_TOKEN=hpt_…second_token… \
  -p 9122:22 -p 9123:23 -p 9180:80 \
  jarnis/honeypot:latest
```

The host updater follows the same rule when it has to add a volume: `jarnis-honeypot-state` for the container named `jarnis-honeypot`, `jarnis-honeypot-state-<container name>` for any other.

## Security

- Password and public-key auth are **always denied**. No shell, no TTY, no HTTP cookie.
- Captured credentials are sent to JARNIS over TLS only. They are not written to stdout.
- Source IP is the TCP peer — `X-Forwarded-For` is ignored.
- At most 64 concurrent connections each for SSH, Telnet, HTTP and HTTPS; extra connections are dropped.
- Control-plane client follows **no** HTTP redirects and uses no HTTP proxy.

Report issues via GitHub Security Advisories on this repository.



## Release pointer (Sensor veraltet)

After each successful Hub publish, CI updates [`deploy/release.json`](deploy/release.json) with the 12-char build id baked into the image (`VERSION=$GITHUB_SHA`). The JARNIS website reads this file so **SENSOR VERALTET** tracks Docker Hub, not a stale GHCR `/etc` pin. That same id is sent as `version` on every config poll (query) and credential check-in (JSON body); a binary built without it sends `dev`.

## Auto-update (GHCR default, Docker Hub still allowed)

Customer images are published to **GHCR** (`ghcr.io/j-a-r-n-i-s/honeypot:latest`) and, when repository secrets are set, also to **Docker Hub** (`jarnis/honeypot:latest`). The host updater defaults to GHCR; Hub remains an allowed `IMAGE`.

The sensor cannot pull a registry itself: it is `--read-only`, has no `docker.sock`, and drops all capabilities. **SENSOR OUTDATED** in the app is UI-only. The host timer is part of a **normal install**. Public guide: https://jarnis.io/guides/honeypot-auto-update.html

Do **not** mount `docker.sock` into the honeypot. Do **not** run Watchtower in or next to this image.

`jarnis-honeypot-update` pulls `ghcr.io/j-a-r-n-i-s/honeypot:latest` by default (or an allowed Hub/GHCR `IMAGE`), then recreates only JARNIS honeypot containers whose digest changed (label `com.jarnis.honeypot=1`, or Config.Image `jarnis/honeypot` / `ghcr.io/j-a-r-n-i-s/honeypot`). Several containers on one host (for example 9022/9023/9080 and 9122/9123/9180) are updated independently. Unrelated containers are never touched. Existing Hub sensors are recognized and recreated onto the configured image without dropping the state volume or host-key mount.

- **Carried over** from the old container: env (token), published ports (tcp/udp, host IP incl. IPv6; container ports the new image does not expose are handled under Image ports), volumes and bind mounts (ro/rw), network mode, labels (except `com.docker.compose.*`), log driver/options, explicitly set hostname/domainname (not with `--network host`/`container:`), `--dns`/`--dns-search`/`--dns-option`, `--add-host`.
- **Image ports**: before the old container is stopped, each published container port is compared with the new image's `Config.ExposedPorts`. A port the image already exposes is kept, host port included. `8080` and `8443` (images before December 2026) move to `80` and `443`, the host port stays. If every other stale binding names the same container port and exactly one exposed port of the same protocol is unused, those bindings are rewritten onto that port and the host port stays. Any other mismatch (for example 9022/9023/9080 against 22/23/80) aborts that container's update, leaves it running, and logs both port lists.
- **Always reset to the hardened defaults**: `--restart unless-stopped`, `--memory 64m`, `--cpus 0.25`, `--pids-limit 64`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, `--tmpfs /tmp:size=8m,mode=1777`.
- **Not carried over**: additional networks, network aliases/static IPs, user, entrypoint/command, workdir, sysctls, ulimits, devices, other tmpfs mounts. Containers whose mount paths or options contain whitespace (or `,`/`:` in paths) are skipped and left running unchanged.
- A container without a mount on `/var/lib/jarnis-honeypot` gets a state volume (see [Multiple instances](#multiple-instances-on-one-host) for the name); a key found in an old writable container layer is copied over.
- **Safe replace**: one run at a time (`flock` on `/run/jarnis-honeypot-update.lock`; symlinks refused). For a **running** sensor, the old container is removed only after the new one has run for `HEALTH_WAIT` seconds (default 8, minimum 3) with no restart. For a **stopped** sensor there is no health gate and no `HEALTH_WAIT`: the new container is created and left stopped, and the old container is removed once that create has succeeded. A paused sensor is treated as stopped (recreated, not started, no health gate). If that stopped or paused sensor had no state volume and the SSH host key could not be copied, the previous container is kept as `<name>.jarnis-prev.<pid>` and the run fails. On any failure, or SIGHUP/SIGINT/SIGTERM, the original container (tracked by ID) is restarted by ID only if it was running and renamed back where possible; a container that a failed `docker create` left under the name (recognised by that attempt's unique `com.jarnis.update-run` label) is removed first. The log and exit code say whether the restore fully succeeded. A leftover `<name>.jarnis-prev.<pid>` container (e.g. after a hard kill) is reported and never touched. A state volume this run created is removed on rollback only if it did not exist before and is still empty and unused; a volume that already existed, or that is not empty, is left in place and logged.
- **Exit status**: `1` if any recreate failed or a honeypot container with the current image is not running (systemd shows the unit as failed), `0` otherwise. **A sensor you stopped on purpose therefore makes the daily run fail** until you start or remove it — or set `ALLOW_STOPPED=1` in `/etc/jarnis-honeypot-update.conf`, which turns this into a warning. The updater never starts a stopped sensor itself: when a new image is out, a stopped sensor is recreated onto it but left stopped (created, not started, no health gate); that run counts it as updated, and later runs apply the `ALLOW_STOPPED` rule above. Containers skipped by policy (no published ports, no token, unsupported mount path/option) are logged and do not fail the run.
- **Compose**: `com.docker.compose.*` labels are not carried over, so after an update a compose-managed sensor is a plain container. For compose installs prefer `docker compose pull && docker compose up -d`; if the host updater already replaced the container, `docker rm -f` it before the next `docker compose up -d` (the state volume is kept).

Daily including weekends (sensors do not sleep). systemd timer at 04:20 host time; cron fallback if there is no systemd. Both schedules use the **host timezone**: the cron line `20 4` (see below) and `OnCalendar=*-*-* 04:20:00` fire at 04:20 on the VPS clock. A host set to UTC therefore updates at 05:20 Europe/Vienna in winter (UTC+1) and 06:20 in summer (UTC+2).

`jarnis-honeypot-update --help` (or `-h`) prints usage and exits 0 without any Docker or network action. Unknown arguments or positionals print a message on stderr and exit 2, also with no action. `--dry-run` inspects matching containers and prints what a real run would do, but does not pull or recreate. Only the CLI flag is honored: a `DRY_RUN` value in the conf file or the environment does not switch a cron or timer run to inspect-only.

### VPS (systemd, preferred)

Download to a scratch dir, **verify the SHA-256 sums**, then install. The script runs daily as root — do not skip the check.

```bash
d=$(mktemp -d) && cd "$d"
for f in jarnis-honeypot-update.sh jarnis-honeypot-update.service jarnis-honeypot-update.timer; do
  curl -fsSL "https://jarnis.io/guides/$f" -o "$f"
done
cat > SHA256SUMS <<'EOF'
b8d0782b11b9181f47eba92a3693e330e8ec42e62086066e3996da11821fef89  jarnis-honeypot-update.sh
d3d16961a46f16b432bd5f58e29a3f1bc50225e0a2ebb166a7c0bde73da56baa  jarnis-honeypot-update.service
04453fcb41355927022705b881f0ad145750f10cd3d8b4fb28103d8166e4e03c  jarnis-honeypot-update.timer
EOF
if sha256sum -c SHA256SUMS; then
  install -m 755 jarnis-honeypot-update.sh /usr/local/sbin/jarnis-honeypot-update
  install -m 644 jarnis-honeypot-update.service jarnis-honeypot-update.timer /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now jarnis-honeypot-update.timer
else
  echo 'CHECKSUM MISMATCH — nothing installed'
fi
cd / && rm -rf "$d"
```

The sums are for the files in this repository (`scripts/jarnis-honeypot-update.sh`, `deploy/systemd/*`); jarnis.io serves byte-identical copies. Update the sums whenever one of these files changes.

**What the checksum protects against:** the sums printed in the jarnis.io guides come from the same server as the files, so on their own they only catch transfer errors and truncated downloads — not a compromised website. Compare the sums with **this README on GitHub** (https://github.com/J-A-R-N-I-S/honeypot#vps-systemd-preferred) before you install. Future work: publish a signed `SHA256SUMS` with each release tag.

Cron fallback (no systemd). The `20 4` is host local time, as above. To pin Europe/Vienna without changing the host timezone, you can set `CRON_TZ` in the cron file (this is a suggestion only; the install line itself is unchanged):

```bash
echo '20 4 * * * root /usr/local/sbin/jarnis-honeypot-update' > /etc/cron.d/jarnis-honeypot-update
# Optional, to run at 04:20 Vienna time even on a UTC host:
#   CRON_TZ=Europe/Vienna
#   20 4 * * * root /usr/local/sbin/jarnis-honeypot-update
```

Disable: `systemctl disable --now jarnis-honeypot-update.timer` (and `rm -f /etc/cron.d/jarnis-honeypot-update` if you used cron).

Optional `/etc/jarnis-honeypot-update.conf`: `NAME` (pin one container; default is every matching honeypot on the host), `IMAGE` (default `ghcr.io/j-a-r-n-i-s/honeypot:latest`; Hub `jarnis/honeypot` still allowed), `ENV_FILE` (used only when `NAME` is set; default `/root/jarnis-honeypot.env`), `HEALTH_WAIT` (seconds the new container must stay up before the old one is removed; default `8`, minimum `3`), `ALLOW_STOPPED` (default `0`; `1` = a stopped sensor with the current image is only a warning), `LOCK_FILE` (default `/run/jarnis-honeypot-update.lock`; a non-root member of the `docker` group running the script by hand cannot create that file and needs e.g. `LOCK_FILE=$XDG_RUNTIME_DIR/jarnis-honeypot-update.lock`), `LOG_FILE` (default `/var/log/jarnis-honeypot-update.log`; every run — cron, systemd timer, or manual — appends a start and end line in UTC with the trigger, the old and new image digests, and the result; set it empty to disable; a symlink is refused — logging is skipped with a warning, the update itself continues; no tokens or secrets are written), `UPDATE_TRIGGER` (optional `cron`, `timer`, or `manual`; any other value is logged as `unknown`; if unset, a tty is treated as manual, a systemd `INVOCATION_ID` as timer, otherwise cron). Without `NAME`, each container keeps its own env from inspect. The script never prints the env file or token.

### CI secrets (Hub publish)

On the GitHub repo **Settings → Secrets and variables → Actions**, add:

| Secret | Purpose |
|--------|---------|
| `DOCKERHUB_USERNAME` | Docker Hub username that can push `jarnis/honeypot` |
| `DOCKERHUB_TOKEN` | Docker Hub access token (read/write) |

When both are set, the `dockerhub` job on `main` pushes `jarnis/honeypot:latest` and `jarnis/honeypot:<sha12>`. If either secret is missing, that job is skipped (GHCR job still runs).

## License

MIT — see [LICENSE](LICENSE).
