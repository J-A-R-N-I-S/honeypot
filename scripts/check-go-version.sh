#!/bin/sh
# Fail if a Go version is hardcoded outside go.mod.
# go.mod (toolchain / go directive) is the single source of truth.
# Also fail if a pinned base-image digest is not the multi-arch index
# for the tag that go.mod selects (golang) or the tag written in the
# Dockerfile (alpine). Docker pulls by digest, so an unchecked digest
# would override GO_VERSION.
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

# Digest of the manifest list (OCI index). image.yml builds linux/amd64,
# which must be one of the platforms in that index. Prints the digest.
registry_index_digest() {
	repo=$1
	tag=$2
	python3 - "$repo" "$tag" <<'PY'
import json, sys, urllib.request
repo, tag = sys.argv[1], sys.argv[2]

def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)

auth = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:%s:pull" % repo
try:
    with urllib.request.urlopen(auth, timeout=30) as resp:
        token = json.load(resp)["token"]
except Exception as exc:
    die("ERROR: registry auth failed for %s: %s" % (repo, exc))
req = urllib.request.Request(
    "https://registry-1.docker.io/v2/%s/manifests/%s" % (repo, tag),
    headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json",
    },
)
try:
    with urllib.request.urlopen(req, timeout=60) as resp:
        digest = resp.headers.get("Docker-Content-Digest") or ""
        ctype = resp.headers.get("Content-Type") or ""
        body = json.load(resp)
except Exception as exc:
    die("ERROR: manifest fetch failed for %s:%s: %s" % (repo, tag, exc))
if "image.index" not in ctype and "manifest.list" not in ctype:
    die("ERROR: %s:%s is not a multi-arch index (%s)" % (repo, tag, ctype))
platforms = [
    (item.get("platform") or {})
    for item in (body.get("manifests") or [])
]
if not any(p.get("os") == "linux" and p.get("architecture") == "amd64" for p in platforms):
    die("ERROR: %s:%s index has no linux/amd64 (image.yml platform)" % (repo, tag))
if len(digest) != 71 or not digest.startswith("sha256:"):
    die("ERROR: bad index digest for %s:%s: %s" % (repo, tag, digest))
print(digest)
PY
}

if [ -f Dockerfile ]; then
	golang_digest=$(awk '
		/^[[:space:]]*ARG[[:space:]]+GOLANG_DIGEST=/ {
			sub(/^[^=]*=/, "")
			gsub(/[[:space:]]/, "")
			print
			found = 1
			exit
		}
		END { if (!found) exit 1 }
	' Dockerfile || true)
	build_from=$(awk '/^[[:space:]]*FROM[[:space:]]+golang:/ { print; exit }' Dockerfile || true)
	alpine_suffix=$(printf '%s\n' "$build_from" | sed -n 's/.*-}alpine\([0-9][0-9]*\(\.[0-9][0-9]*\)*\).*/\1/p')
	case "$build_from" in
		*'@${GOLANG_DIGEST}'*) digest_ref_ok=1 ;;
		*) digest_ref_ok=0 ;;
	esac
	if [ -z "$golang_digest" ] || [ "$digest_ref_ok" -ne 1 ] || [ -z "$alpine_suffix" ]; then
		echo "ERROR: Dockerfile must pin golang via ARG GOLANG_DIGEST and FROM golang:\${GO_VERSION:+\$GO_VERSION-}alpine<ver>@\${GOLANG_DIGEST}" >&2
		fail=1
	elif ! printf '%s\n' "$golang_digest" | grep -Eq '^sha256:[a-f0-9]{64}$'; then
		echo "ERROR: GOLANG_DIGEST is not a sha256 digest: $golang_digest" >&2
		fail=1
	else
		expected_golang_tag="${go_mod_version}-alpine${alpine_suffix}"
		if ! live_golang=$(registry_index_digest library/golang "$expected_golang_tag"); then
			fail=1
		elif [ "$live_golang" != "$golang_digest" ]; then
			echo "ERROR: GOLANG_DIGEST $golang_digest != index of golang:${expected_golang_tag} ($live_golang)" >&2
			echo "ERROR: go.mod ($go_mod_version) selects that tag; the digest must not pin a different image" >&2
			fail=1
		else
			echo "OK: golang:${expected_golang_tag} index $golang_digest"
		fi
		if [ -f renovate.json ]; then
			tags=$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+-alpine[0-9]+(\.[0-9]+)*' renovate.json | sort -u || true)
			if [ -z "$tags" ]; then
				echo "ERROR: renovate.json does not track golang:${expected_golang_tag} for the digest bump" >&2
				fail=1
			else
				for tracked in $tags; do
					if [ "$tracked" != "$expected_golang_tag" ]; then
						echo "ERROR: renovate.json tracks golang:${tracked} but go.mod selects golang:${expected_golang_tag}" >&2
						fail=1
					fi
				done
			fi
		fi
	fi

	alpine_line=$(awk '/^[[:space:]]*FROM[[:space:]]+alpine:/ { line = $0 } END { print line }' Dockerfile || true)
	alpine_tag=$(printf '%s\n' "$alpine_line" | sed -n 's/^[[:space:]]*FROM[[:space:]][[:space:]]*alpine:\([^@[:space:]]*\)@sha256:[a-f0-9]\{64\}.*/\1/p')
	alpine_digest=$(printf '%s\n' "$alpine_line" | sed -n 's/^[[:space:]]*FROM[[:space:]][[:space:]]*alpine:[^@[:space:]]*@\(sha256:[a-f0-9]\{64\}\).*/\1/p')
	if [ -z "$alpine_tag" ] || [ -z "$alpine_digest" ]; then
		echo "ERROR: runtime image must be FROM alpine:<tag>@sha256:<64 hex>" >&2
		fail=1
	elif ! live_alpine=$(registry_index_digest library/alpine "$alpine_tag"); then
		fail=1
	elif [ "$live_alpine" != "$alpine_digest" ]; then
		echo "ERROR: alpine digest $alpine_digest != index of alpine:${alpine_tag} ($live_alpine)" >&2
		fail=1
	else
		echo "OK: alpine:${alpine_tag} index $alpine_digest"
	fi
fi

if [ "$fail" -ne 0 ]; then
	echo "FAILED: Go version or base-image digest check (single source: go.mod -> $go_mod_version)" >&2
	exit 1
fi

echo "OK: go.mod is the single source of truth for the Go version ($go_mod_version)"
