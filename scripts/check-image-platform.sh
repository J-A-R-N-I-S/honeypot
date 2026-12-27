#!/bin/sh
# Build one platform image and assert Os/Arch(/Variant), ELF machine, and
# OCI labels. Exit 0 only when all match. Used locally and for mutant checks.
#
# Usage: scripts/check-image-platform.sh <platform> [image-tag]
# Example: scripts/check-image-platform.sh linux/arm64 hp:linux/arm64
set -eu

platform=${1:?platform required (e.g. linux/amd64)}
# Docker tags cannot contain '/'; default to hp-<os>-<arch>[-<variant>].
safe=$(printf '%s' "$platform" | tr '/' '-')
tag=${2:-"hp:${safe}"}

case "$platform" in
	linux/amd64)
		want_plat='linux/amd64'
		want_elf='x86-64'
		;;
	linux/arm64)
		want_plat='linux/arm64'
		want_elf='ARM aarch64'
		;;
	linux/arm/v7)
		want_plat='linux/arm/v7'
		want_elf='ARM,'
		want_goarm='GOARM=7'
		;;
	*)
		echo "unsupported platform: $platform" >&2
		exit 2
		;;
esac
want_goarm=${want_goarm:-}

GO_VERSION=$(awk '
	/^toolchain[[:space:]]+go[0-9]/ { sub(/^go/, "", $2); tc = $2 }
	/^go[[:space:]]+[0-9]/          { gv = $2 }
	END { v = (tc != "" ? tc : gv); if (v == "") exit 1; print v }
' go.mod)
GOLANG_DIGEST=$(awk '
	/^[[:space:]]*ARG[[:space:]]+GOLANG_DIGEST=/ {
		sub(/^[^=]*=/, "")
		gsub(/[[:space:]]/, "")
		print
		found = 1
		exit
	}
	END { if (!found) exit 1 }
' Dockerfile)
# Prefer env (mutant archives have no .git); else git HEAD; else unknown.
REVISION=${REVISION:-$(git rev-parse HEAD 2>/dev/null || true)}
REVISION=${REVISION:-unknown}
VERSION=${VERSION:-$REVISION}
SOURCE=${SOURCE:-https://github.com/J-A-R-N-I-S/honeypot}

docker buildx build \
	--platform "$platform" \
	--load \
	-t "$tag" \
	--build-arg "VERSION=$VERSION" \
	--build-arg "GO_VERSION=$GO_VERSION" \
	--build-arg "GOLANG_DIGEST=$GOLANG_DIGEST" \
	--build-arg "REVISION=$REVISION" \
	--build-arg "SOURCE=$SOURCE" \
	.

got_plat=$(docker image inspect -f '{{.Os}}/{{.Architecture}}{{if .Variant}}/{{.Variant}}{{end}}' "$tag")
if [ "$got_plat" != "$want_plat" ]; then
	echo "platform mismatch: got $got_plat want $want_plat" >&2
	exit 1
fi

cid=$(docker create "$tag")
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
bin=$(mktemp)
docker cp "$cid:/jarnis-honeypot" "$bin"
elf=$(file -b "$bin")
case "$elf" in
	*"$want_elf"*) ;;
	*)
		echo "ELF mismatch for $platform: $elf (want substring $want_elf)" >&2
		rm -f "$bin"
		exit 1
		;;
esac
if [ -n "$want_goarm" ]; then
	# file(1) cannot tell GOARM=6 from GOARM=7; buildinfo can.
	# Also require Dockerfile TARGETVARIANT→GOARM wiring so removing it fails
	# even when the Go toolchain default is already GOARM=7 for linux/arm.
	# Require the executable case that maps TARGETVARIANT→goarm (not comments).
	if ! grep -Eq 'case[[:space:]]+"\$\{TARGETVARIANT\}"' Dockerfile \
		|| ! grep -Eq 'v7\)[[:space:]]*goarm=7' Dockerfile; then
		echo "Dockerfile missing TARGETVARIANT→GOARM=7 case for arm/v7" >&2
		rm -f "$bin"
		exit 1
	fi
	buildinfo=$(go version -m "$bin" 2>/dev/null || true)
	case "$buildinfo" in
		*"$want_goarm"*) ;;
		*)
			echo "GOARM mismatch for $platform: want $want_goarm in buildinfo" >&2
			printf '%s\n' "$buildinfo" >&2
			rm -f "$bin"
			exit 1
			;;
	esac
fi
rm -f "$bin"

labels=$(docker image inspect -f '{{json .Config.Labels}}' "$tag")
for key in org.opencontainers.image.source org.opencontainers.image.revision org.opencontainers.image.version; do
	case "$labels" in
		*"$key"*) ;;
		*)
			echo "missing label $key in $labels" >&2
			exit 1
			;;
	esac
done
case "$labels" in
	*"$SOURCE"*) ;;
	*)
		echo "source label value missing in $labels" >&2
		exit 1
		;;
esac
case "$labels" in
	*"$REVISION"*) ;;
	*)
		echo "revision label value missing in $labels" >&2
		exit 1
		;;
esac

echo "ok $platform plat=$got_plat elf=$elf"
echo "labels=$labels"
