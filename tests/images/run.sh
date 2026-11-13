#!/usr/bin/env bash
# Root-only end-to-end checks for phase 4 (images and overlayfs).
#
# Run as root with an isolated VESSEL_ROOT. This suite pulls from Docker Hub,
# so it is not part of `make test-root`; use `make test-images` or run it
# directly. It never touches /var/lib/vessel.
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
    echo "tests/images/run.sh must run as root" >&2
    exit 1
fi

repo=$(cd "$(dirname "$0")/../.." && pwd)
bin=${VESSEL_BIN:-$repo/target/debug/vessel}
test_root=${VESSEL_TEST_ROOT:-/var/lib/vessel-test}
import_root=$test_root/images/alpine/rootfs

if [[ ! -x $bin ]]; then
    echo "missing vessel binary at $bin (run make build)" >&2
    exit 1
fi
if [[ ! -d $import_root ]]; then
    echo "missing test image at $import_root" >&2
    exit 1
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/vessel-images-test.XXXXXX")
state=$work/state
config=$work/config.json
export VESSEL_ROOT=$state
export VESSEL_CONFIG=$config
export HOME=${HOME:-/root}
mkdir -p "$state"
printf '{}\n' >"$config"

cleanup() {
    rm -rf "$work"
}
trap cleanup EXIT

pass() { printf 'ok   - %s\n' "$1"; }
fail() { printf 'FAIL - %s\n' "$1" >&2; exit 1; }
run() { "$bin" "$@"; }

json_field() {
    local expression=$1
    jq -r "$expression"
}

# Pull a single-layer image and exercise the acceptance checks.
pull_json=$(run --json pull alpine)
grep -q '"reference":"docker.io/library/alpine:latest"' <<<"$pull_json" ||
    fail "pull alpine did not return the normalized reference"
pass "pull alpine"

images=$(run images)
grep -q '^alpine' <<<"$images" || fail "vessel images does not list alpine"
pass "vessel images lists alpine"

os_release=$(run run --rm alpine cat /etc/os-release)
grep -qi 'alpine' <<<"$os_release" || fail "alpine /etc/os-release was unexpected"
pass "vessel run alpine cat /etc/os-release"

run run --name phase4-write alpine sh -c 'echo hi > /x'
if run run --rm alpine cat /x >/dev/null 2>&1; then
    fail "a write from one container was visible in a second container"
fi
pass "container writes do not persist into the image"
run rm phase4-write >/dev/null

# A second pull must reuse the content-addressed layer.
second_pull=$(run --json pull alpine)
downloaded=$(json_field '.downloaded_layers' <<<"$second_pull")
[[ $downloaded == 0 ]] || fail "second pull downloaded $downloaded layer(s)"
pass "second pull transfers no layers"

# Multi-layer image, including digest verification during unpack.
run pull nginx >/dev/null
nginx_version=$(run run --rm nginx nginx -v 2>&1)
grep -q 'nginx version:' <<<"$nginx_version" || fail "nginx did not run"
pass "pull and run multi-layer nginx"

# Simulate an interrupted layer transfer: keep a valid prefix in the .partial
# file, remove the final blob, and pull again. The registry must resume with a
# Range request and the compressed digest must still verify.
blob_info=$(find "$state/content/sha256" -type f -printf '%s %p\n' | sort -nr | head -1)
blob_size=${blob_info%% *}
blob_path=${blob_info#* }
head -c 1048576 "$blob_path" >"$blob_path.partial"
rm -f "$blob_path"
resume_pull=$(run --json pull nginx)
resumed=$(json_field '.downloaded_layers' <<<"$resume_pull")
[[ $resumed -ge 1 ]] || fail "resumed pull did not download the interrupted layer"
[[ $(stat -c '%s' "$blob_path") -eq $blob_size ]] || fail "resumed blob has the wrong size"
run run --rm nginx nginx -v >/dev/null 2>&1 || fail "nginx failed after resumed pull"
pass "HTTP range resume and digest verification"

# Two containers from the same image must have independent upper layers.
run run --rm alpine sh -c 'echo A > /x; sleep 2; cat /x' >"$work/a.out" 2>"$work/a.err" &
pid_a=$!
run run --rm alpine sh -c 'echo B > /x; sleep 2; cat /x' >"$work/b.out" 2>"$work/b.err" &
pid_b=$!
wait "$pid_a" || { cat "$work/a.err" >&2; fail "concurrent container A failed"; }
wait "$pid_b" || { cat "$work/b.err" >&2; fail "concurrent container B failed"; }
[[ $(cat "$work/a.out") == A ]] || fail "concurrent container A saw the wrong /x"
[[ $(cat "$work/b.out") == B ]] || fail "concurrent container B saw the wrong /x"
pass "concurrent containers have independent writes"

# Missing images use the stable image error and Docker's 125 exit code.
set +e
missing=$(run pull doesnotexist-xyz 2>&1)
missing_rc=$?
set -e
[[ $missing_rc -eq 125 ]] || fail "missing image exited $missing_rc (expected 125)"
grep -q 'E_IMAGE_NOT_FOUND' <<<"$missing" || fail "missing image did not report E_IMAGE_NOT_FOUND"
pass "missing image exits 125 with E_IMAGE_NOT_FOUND"

# OCI save/load round-trip.
run save -o "$work/alpine.tar" alpine
run rmi alpine >/dev/null
if run images | grep -q '^alpine'; then
    fail "rmi did not untag alpine"
fi
run load -i "$work/alpine.tar" >/dev/null
run run --rm alpine /bin/echo load-ok >/dev/null
pass "save/load round-trip"

# Hand-made rootfs import.
run import "$import_root" imported:latest >/dev/null
imported=$(run run --rm imported /bin/echo import-ok)
[[ $imported == import-ok ]] || fail "imported image did not run"
pass "vessel import <dir>"

# Image inspect and prune commands exist and produce JSON.
run --json image inspect alpine | jq -e '.[0].manifest_digest' >/dev/null ||
    fail "image inspect did not return a manifest digest"
pass "vessel image inspect"

run --json image prune | jq -e '.pruned | type == "array"' >/dev/null ||
    fail "image prune did not return a pruned list"
pass "vessel image prune"

# Read-only overlay root.
set +e
run run --read-only --rm alpine touch /x >/dev/null 2>&1
readonly_rc=$?
set -e
[[ $readonly_rc -ne 0 ]] || fail "read-only root accepted a write to /x"
run run --read-only --rm alpine touch /tmp/y >/dev/null
pass "read-only rootfs with writable /tmp"

# rm removes the per-container overlay directories.
run run --name overlay-cleanup alpine true >/dev/null
container_id=$(run --json inspect overlay-cleanup | jq -r '.config.id')
[[ -d $state/containers/$container_id/overlay ]] || fail "overlay dirs were not created"
run rm overlay-cleanup >/dev/null
[[ ! -e $state/containers/$container_id/overlay ]] || fail "overlay dirs survived rm"
pass "rm removes overlay dirs"

# Doctor sees the isolated data root on ext4.
run --json doctor | jq -e '.checks[] | select(.name == "data_root" and .status == "ok")' >/dev/null ||
    fail "doctor did not report an overlay-compatible data root"
pass "doctor data_root check"

echo "all phase 4 image checks passed"
