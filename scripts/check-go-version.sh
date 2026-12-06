#!/bin/sh
# Fail if a Go version is hardcoded outside go.mod.
# go.mod (toolchain / go directive) is the single source of truth.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"

if [ ! -f go.mod ]; then
	echo "ERROR: go.mod not found" >&2
	exit 1
fi

go_mod_version=$(awk '
	/^toolchain[[:space:]]+go[0-9]/ { sub(/^go/, "", $2); tc = $2 }
	/^go[[:space:]]+[0-9]/          { gv = $2 }
	END { v = (tc != "" ? tc : gv); if (v != "") print v }
' go.mod)

if [ -z "$go_mod_version" ]; then
	echo "ERROR: could not read Go version from go.mod" >&2
	exit 1
fi

fail=0

if [ -e .go-version ]; then
	echo "ERROR: .go-version duplicates the Go version (use go.mod as the single source)" >&2
	fail=1
fi

if [ -f .tool-versions ] && grep -Eq '^[[:space:]]*golang[[:space:]]' .tool-versions; then
	echo "ERROR: .tool-versions pins golang (use go.mod as the single source)" >&2
	fail=1
fi

check_file() {
	file=$1
	mode=$2
	[ -f "$file" ] || return 0

	if ! awk -v file="$file" -v mode="$mode" '
		/^[[:space:]]*#/ { next }
		{
			bad = 0
			if (mode == "workflow" && $0 ~ /(^|[^A-Za-z0-9_-])go-version[[:space:]]*:/) {
				bad = 1
			}
			if ($0 ~ /golang:[0-9]+(\.[0-9]+)*/) {
				bad = 1
			}
			if ($0 ~ /(GO_VERSION|GO_TAG)[[:space:]]*[:=][[:space:]]*["\047]?[0-9]+\.[0-9]+/) {
				bad = 1
			}
			if ($0 ~ /(^|[^A-Za-z0-9_.-])go1\.[0-9]+(\.[0-9]+)?([^0-9]|$)/) {
				bad = 1
			}
			if (bad) {
				printf "ERROR: hardcoded Go version in %s:%d: %s\n", file, NR, $0 > "/dev/stderr"
				found = 1
			}
		}
		END { exit found ? 1 : 0 }
	' "$file"; then
		fail=1
	fi
}

for f in .github/workflows/*.yml .github/workflows/*.yaml; do
	check_file "$f" workflow
done

for f in Dockerfile Dockerfile.* *.Dockerfile docker-compose*.yml docker-compose*.yaml compose*.yml compose*.yaml Makefile; do
	check_file "$f" generic
done

for f in scripts/*; do
	case "$f" in
		scripts/check-go-version.sh|scripts/*_test.go) continue ;;
	esac
	check_file "$f" generic
done

if [ "$fail" -ne 0 ]; then
	echo "FAILED: hardcoded Go version found outside go.mod (single source: go.mod -> $go_mod_version)" >&2
	exit 1
fi

echo "OK: go.mod is the single source of truth for the Go version ($go_mod_version)"
