#!/bin/sh
# Build one platform image and assert Os/Arch(/Variant), ELF machine, and
# OCI labels. Exit 0 only when all match. Used locally and for mutant checks.
#
# Usage: scripts/check-image-platform.sh <platform> [image-tag]
# Example: scripts/check-image-platform.sh linux/arm64 hp:linux/arm64
set -eu

platform=${1:?platform required (e.g. linux/amd64)}
tag=${2:-"hp:${platform}"}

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
		;;
	*)
		echo "unsupported platform: $platform" >&2
		exit 2
		;;
esac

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
REVISION=$(git rev-parse HEAD)
VERSION=$REVISION
SOURCE=https://github.com/J-A-R-N-I-S/honeypot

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
rm -f "$bin"
case "$elf" in
	*"$want_elf"*) ;;
	*)
		echo "ELF mismatch for $platform: $elf (want substring $want_elf)" >&2
		exit 1
		;;
esac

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
