# syntax=docker/dockerfile:1
# Go version is derived from go.mod (never hardcoded here).
# CI passes --build-arg GO_VERSION=<ver> read from go.mod.
# GOLANG_DIGEST is the multi-arch index of golang:$GO_VERSION-alpine3.24.
# scripts/check-go-version.sh checks that digest against the tag go.mod
# selects, so the pin cannot pull a different Go. GOTOOLCHAIN=auto also
# honors go.mod. Local builds may omit GO_VERSION; the digest still
# selects that index.
#
# Cross-compile: build stage runs on $BUILDPLATFORM; Go targets
# $TARGETOS/$TARGETARCH (GOARM from $TARGETVARIANT). No QEMU for the Go
# build. Runtime stage has no RUN (certs/dirs/start.sh via COPY) so arm
# images assemble without binfmt either.
ARG GO_VERSION
ARG GOLANG_DIGEST=sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868
# Unreferenced pin stage: scripts/check-go-version.sh matches the first
# `FROM golang:` line (no --platform). Real compile is the next stage.
FROM golang:${GO_VERSION:+$GO_VERSION-}alpine3.24@${GOLANG_DIGEST} AS golang_digest_pin
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION:+$GO_VERSION-}alpine3.24@${GOLANG_DIGEST} AS build
WORKDIR /src
ENV GOTOOLCHAIN=auto
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH
ARG TARGETVARIANT
ARG VERSION=dev
RUN short=$(printf '%s' "$VERSION" | cut -c1-12) \
 && goarm= \
 && case "${TARGETVARIANT}" in \
      v7) goarm=7 ;; \
      v6) goarm=6 ;; \
    esac \
 && CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" GOARM="$goarm" \
    go build -trimpath -ldflags="-s -w -X github.com/j-a-r-n-i-s/honeypot/internal/jarnis.Version=${short}" \
    -o /out/jarnis-honeypot ./cmd/jarnis-honeypot

# Empty state dir with mode 0700, built on $BUILDPLATFORM (no arm QEMU).
# COPY --chmod=700 of that dir into the runtime image preserves the mode
# without a target-platform RUN (and without a .keep file in the volume).
FROM --platform=$BUILDPLATFORM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS statedir
RUN mkdir -m 700 /statedir

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/J-A-R-N-I-S/honeypot
LABEL org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.version="${VERSION}"
# /var/lib/jarnis-honeypot: state volume (SSH host key + config.json cache).
# root:root 0700 — the sensor runs as root with all capabilities dropped, so
# it can write here only as the owner. A new named volume inherits this.
# ca-certificates.crt is arch-independent; copy from the build stage so the
# runtime stage needs no RUN/apk (and no QEMU on arm).
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chmod=700 --from=statedir /statedir /var/lib/jarnis-honeypot
COPY --chmod=755 --from=build /out/jarnis-honeypot /jarnis-honeypot
COPY --chmod=755 <<'EOT' /usr/local/bin/jarnis-honeypot
#!/bin/sh
exec /jarnis-honeypot "$@"
EOT
COPY --chmod=755 <<'EOT' /start.sh
#!/bin/sh
exec /jarnis-honeypot "$@"
EOT
# 22 ssh, 23 telnet, 80 http, 443 https (self-signed), 25/587/465 smtp,
# 143/993 imap, 110/995 pop3. Publish only what the host should offer.
EXPOSE 22 23 80 443 25 587 465 143 993 110 995
# P31: health = heartbeat file on the /tmp tmpfs, refreshed every 15s only while
# the ssh/telnet/http listeners are all accepting (H1). Deliberately not a port
# probe (would be logged/reported as attacker traffic). Waiting for
# HONEYPOT_TOKEN reports healthy with a message, so autoheal cannot restart-loop
# a sensor without token (H2, see README "Health check").
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["/jarnis-honeypot", "healthcheck"]
USER root
# start command empty, or /start.sh / /jarnis-honeypot
ENTRYPOINT ["/jarnis-honeypot"]
CMD []
