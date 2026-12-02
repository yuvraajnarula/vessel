#!/usr/bin/env bash
# Phase 11: Docker API compatibility gateway conformance checks.
#
# Exercises the vessel-compat gateway over a unix socket with plain HTTP, so it
# does not require the Docker CLI to be installed. Run it as root or as a user
# with a writable VESSEL_ROOT; it uses an isolated data root and socket.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VESSEL_BIN="${VESSEL_BIN:-$ROOT/target/debug/vessel}"
COMPAT_BIN="${VESSEL_COMPAT_BIN:-$ROOT/target/debug/vessel-compat}"
WORK="$(mktemp -d)"
SOCKET="$WORK/docker.sock"
DATA="$WORK/data"

cleanup() {
  if [[ -n "${COMPAT_PID:-}" ]]; then
    kill "$COMPAT_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

pass() { echo "  ok: $*"; }
fail() { echo "  FAIL: $*"; exit 1; }

# Build a minimal alpine rootfs so a container can run without network.
ALPINE="$DATA/images/alpine/rootfs"
mkdir -p "$ALPINE"
# A static /bin/true-ish payload: use the host's sh as a stand-in rootfs.
mkdir -p "$ALPINE/bin"
if [[ -x /bin/busybox ]]; then
  cp /bin/busybox "$ALPINE/bin/sh" 2>/dev/null || true
elif [[ -x /bin/dash ]]; then
  cp /bin/dash "$ALPINE/bin/sh"
elif [[ -x /bin/sh ]]; then
  cp /bin/sh "$ALPINE/bin/sh"
fi

export VESSEL_ROOT="$DATA"
export VESSEL_ROOTLESS=0
export VESSEL_COMPAT_ROOTLESS=0
export VESSEL_COMPAT_SOCKET="$SOCKET"
export VESSEL_COMPAT_NO_IDLE=1
export VESSEL_NO_IDLE=1
"$COMPAT_BIN" >/dev/null 2>&1 &
COMPAT_PID=$!
for _ in $(seq 1 50); do
  [[ -S "$SOCKET" ]] && break
  sleep 0.1
done
[[ -S "$SOCKET" ]] || fail "vessel-compat did not create its socket"

req() { # method path [body]
  local method="$1" path="$2" body="${3:-}"
  curl -s -o "$WORK/out" -w '%{http_code}' -X "$method" --unix-socket "$SOCKET" \
    -H 'Content-Type: application/json' ${body:+-d "$body"} "http://vessel$path"
}

code=$(req GET /_ping)
[[ "$code" == "200" ]] || fail "/_ping returned $code"
pass "GET /_ping -> 200"

code=$(req GET /version)
[[ "$code" == "200" ]] || fail "/version returned $code"
grep -q api_version "$WORK/out" || fail "/version body missing api_version"
pass "GET /version -> 200"

code=$(req GET /v1.24/info)
[[ "$code" == "200" ]] || fail "/v1.24/info returned $code"
pass "GET /v1.24/info -> 200 (version prefix stripped)"

code=$(req GET /v1.24/containers/json)
[[ "$code" == "200" ]] || fail "/containers/json returned $code"
pass "GET /v1.24/containers/json -> 200"

code=$(req GET /v1.24/containers/nope/json)
[[ "$code" == "404" ]] || fail "unknown container returned $code"
pass "GET /containers/nope/json -> 404"

code=$(req POST /v1.24/containers/create '{"Image":"alpine","Cmd":["/bin/true"]}')
[[ "$code" == "201" ]] || fail "container create returned $code"
grep -q '"Id"' "$WORK/out" || fail "create response missing Id"
CID=$(grep -o '"Id":"[^"]*"' "$WORK/out" | head -1 | cut -d'"' -f4)
[[ -n "$CID" ]] || fail "empty container id"
pass "POST /containers/create -> 201 (id=$CID)"

code=$(req GET "/v1.24/containers/$CID/json")
[[ "$code" == "200" ]] || fail "container inspect returned $code"
pass "GET /containers/$CID/json -> 200"

code=$(req POST "/v1.24/containers/$CID/start")
[[ "$code" == "204" || "$code" == "200" ]] || fail "container start returned $code"
pass "POST /containers/$CID/start -> $code"

sleep 1
code=$(req DELETE "/v1.24/containers/$CID?force=1")
[[ "$code" == "204" || "$code" == "200" ]] || fail "container remove returned $code"
pass "DELETE /containers/$CID -> $code"

# Image tag + remove round-trip.
code=$(req POST "/v1.24/containers/create" '{"Image":"alpine","Cmd":["/bin/true"],"name":"tagme"}')
[[ "$code" == "201" ]] || fail "named container create returned $code"
pass "POST /containers/create (name=tagme) -> 201"

code=$(req POST "/v1.24/images/alpine/tag?tag=local")
[[ "$code" == "201" || "$code" == "200" ]] || fail "image tag returned $code"
pass "POST /images/alpine/tag -> $code"

code=$(req GET "/v1.24/images/alpine:local/json")
[[ "$code" == "200" ]] || fail "tagged image inspect returned $code"
pass "GET /images/alpine:local/json -> 200"

code=$(req DELETE "/v1.24/images/alpine:local")
[[ "$code" == "200" || "$code" == "204" ]] || fail "image remove returned $code"
pass "DELETE /images/alpine:local -> $code"

# Restart + wait on a daemon container. The rootfs only guarantees /bin/sh,
# so use a shell loop instead of an external sleep binary.
code=$(req POST "/v1.24/containers/create" '{"Image":"alpine","Cmd":["/bin/sh","-c","while :; do :; done"]}')
[[ "$code" == "201" ]] || fail "restart container create returned $code"
CID2=$(grep -o '"Id":"[^"]*"' "$WORK/out" | head -1 | cut -d'"' -f4)
code=$(req POST "/v1.24/containers/$CID2/start")
[[ "$code" == "204" || "$code" == "200" ]] || fail "restart container start returned $code"
pass "POST /containers/$CID2/start -> $code"

code=$(req POST "/v1.24/containers/$CID2/restart")
[[ "$code" == "200" || "$code" == "204" ]] || fail "container restart returned $code: $(cat "$WORK/out")"
pass "POST /containers/$CID2/restart -> $code"

code=$(req POST "/v1.24/containers/$CID2/stop?t=1")
[[ "$code" == "204" || "$code" == "200" ]] || fail "container stop returned $code: $(cat "$WORK/out")"
pass "POST /containers/$CID2/stop -> $code"

code=$(req POST "/v1.24/containers/$CID2/wait?t=10")
[[ "$code" == "200" ]] || fail "container wait returned $code"
grep -q '"StatusCode"' "$WORK/out" || fail "wait body missing StatusCode"
pass "POST /containers/$CID2/wait -> 200"

# Logs (non-follow), stats and events.
code=$(req GET "/v1.24/containers/$CID2/logs?follow=0")
[[ "$code" == "200" ]] || fail "container logs returned $code"
pass "GET /containers/$CID2/logs -> 200"

code=$(req GET "/v1.24/containers/$CID2/stats?stream=0")
[[ "$code" == "200" ]] || fail "container stats returned $code"
pass "GET /containers/$CID2/stats -> 200"

code=$(req GET "/v1.24/containers/$CID2/top")
[[ "$code" == "200" ]] || fail "container top returned $code"
pass "GET /containers/$CID2/top -> 200"

code=$(req DELETE "/v1.24/containers/$CID2?force=1")
[[ "$code" == "204" || "$code" == "200" ]] || fail "sleep container remove returned $code"
pass "DELETE /containers/$CID2 -> $code"

code=$(req GET "/v1.24/events?follow=0")
[[ "$code" == "200" ]] || fail "events returned $code"
pass "GET /events -> 200"

# Networks and volumes.
code=$(req GET /v1.24/networks)
[[ "$code" == "200" ]] || fail "networks list returned $code"
pass "GET /networks -> 200"

code=$(req POST /v1.24/volumes/create '{"Name":"v1"}')
[[ "$code" == "201" || "$code" == "200" ]] || fail "volume create returned $code"
grep -q '"Name":"v1"' "$WORK/out" || fail "volume create body missing Name: $(cat "$WORK/out")"
pass "POST /volumes/create -> $code"

code=$(req GET /v1.24/volumes/v1)
[[ "$code" == "200" ]] || fail "volume inspect returned $code"
pass "GET /volumes/v1/json -> 200"

code=$(req DELETE "/v1.24/volumes/v1")
[[ "$code" == "200" || "$code" == "204" ]] || fail "volume remove returned $code"
pass "DELETE /volumes/v1 -> $code"

# Out-of-scope endpoints return a clear message.
code=$(req POST /v1.24/build)
[[ "$code" == "500" || "$code" == "501" ]] || fail "docker build returned $code"
grep -qi 'vessel load' "$WORK/out" || fail "build error did not mention vessel load"
pass "POST /build -> $code (points to vessel load)"

code=$(req POST "/v1.24/images/alpine/push")
[[ "$code" == "501" ]] || fail "image push returned $code"
pass "POST /images/alpine/push -> 501"

code=$(req GET /v1.24/unknown/endpoint)
[[ "$code" == "501" ]] || fail "unknown endpoint returned $code"
grep -q 'not supported' "$WORK/out" || fail "501 body missing 'not supported'"
pass "GET /unknown/endpoint -> 501 with message"

# The 501 counter is exposed on /info so operators can see which endpoints
# to implement next (roadmap 11.5).
code=$(req GET /v1.24/info)
[[ "$code" == "200" ]] || fail "info returned $code"
grep -q '"vessel_compat_unsupported_requests"' "$WORK/out" || fail "info missing unsupported counter"
pass "GET /info exposes vessel_compat_unsupported_requests"

echo "compat: all checks passed"