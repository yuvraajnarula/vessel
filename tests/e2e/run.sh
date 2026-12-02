#!/usr/bin/env bash
# Unprivileged CLI end-to-end checks. Run by `make test-e2e` or directly.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/debug/vessel"}

if [[ ! -x "$bin" ]]; then
    echo "e2e: binary not found at $bin (run 'cargo build' first)" >&2
    exit 1
fi

failures=0
pass() { printf 'ok   - %s\n' "$1"; }
fail() { printf 'FAIL - %s\n' "$1" >&2; failures=$((failures + 1)); }

version=$("$bin" --version)
if [[ "$version" == vessel* ]]; then
    pass "--version prints a version"
else
    fail "--version output was: $version"
fi

if "$bin" --help >/dev/null; then
    pass "--help exits 0"
else
    fail "--help exited non-zero"
fi

set +e
"$bin" definitely-not-a-command >/dev/null 2>&1
rc=$?
set -e
if [[ $rc -eq 2 ]]; then
    pass "unknown subcommand exits 2"
else
    fail "unknown subcommand exited $rc (expected 2)"
fi

set +e
json=$("$bin" doctor --json 2>/dev/null)
doctor_rc=$?
set -e

if jq -e . >/dev/null 2>&1 <<<"$json"; then
    pass "doctor --json emits valid JSON on stdout"
else
    fail "doctor --json did not emit valid JSON"
fi

if jq -e '.checks | length >= 8' >/dev/null 2>&1 <<<"$json"; then
    pass "doctor --json contains all checks"
else
    fail "doctor --json is missing checks"
fi

if jq -e '(.summary.ok + .summary.warnings + .summary.failures) == (.checks | length)' >/dev/null 2>&1 <<<"$json"; then
    pass "doctor summary counts match checks"
else
    fail "doctor summary is missing or inconsistent"
fi

if jq -e '.checks[] | select(.name == "kernel" or .name == "cgroup_v2" or .name == "data_root")' >/dev/null 2>&1 <<<"$json"; then
    pass "doctor reports kernel, cgroup_v2 and data_root"
else
    fail "doctor is missing required check names"
fi

if [[ $doctor_rc -eq 0 || $doctor_rc -eq 1 ]]; then
    pass "doctor exit code is 0 (healthy) or 1 (failures)"
else
    fail "doctor exited $doctor_rc"
fi

text=$("$bin" doctor 2>/dev/null || true)
if grep -q '^Vessel doctor ' <<<"$text" && grep -q '^Summary: ' <<<"$text"; then
    pass "doctor human output has a header and summary"
else
    fail "doctor human output is malformed"
fi

# State commands must work against an empty, isolated store. This keeps the
# unprivileged suite from reading or writing the developer's real containers.
e2e_root=$(mktemp -d)
handler_daemon_pid=
cleanup_e2e() {
    "$bin" daemon stop >/dev/null 2>&1 || true
    if [[ -n ${handler_daemon_pid:-} ]]; then
        kill -9 "$handler_daemon_pid" 2>/dev/null || true
        wait "$handler_daemon_pid" 2>/dev/null || true
    fi
    rm -rf "$e2e_root"
}
trap cleanup_e2e EXIT
export VESSEL_ROOT="$e2e_root"
export VESSEL_RUNTIME_DIR="$e2e_root/run"
export VESSEL_EXEC_DIR="$e2e_root/exec"
export XDG_DATA_HOME="$e2e_root/data"
export XDG_RUNTIME_DIR="$e2e_root/user-run"
export VESSELD_BIN="$repo_root/target/debug/vesseld"
export VESSEL_SHIM_BIN="$repo_root/target/debug/vessel-shim"
export VESSEL_NO_IDLE=1
mkdir -p "$VESSEL_RUNTIME_DIR" "$VESSEL_EXEC_DIR" "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR" \
    "$VESSEL_ROOT/images/alpine/rootfs"
cp /bin/true "$VESSEL_ROOT/images/alpine/rootfs/true"

set +e
error_json=$("$bin" --json run ../../etc 2>/dev/null)
traversal_rc=$?
set -e
if [[ $traversal_rc -eq 125 ]] && jq -e '.error.code == "E_INVALID_ARGUMENT"' >/dev/null 2>&1 <<<"$error_json"; then
    pass "traversal image name exits 125 with E_INVALID_ARGUMENT"
else
    fail "traversal image name: rc=$traversal_rc output=$error_json"
fi

set +e
missing_json=$("$bin" --json run doesnotexist-xyz 2>/dev/null)
missing_rc=$?
set -e
if [[ $missing_rc -eq 125 ]] && jq -e '.error.code == "E_IMAGE_NOT_FOUND"' >/dev/null 2>&1 <<<"$missing_json"; then
    pass "missing image exits 125 with E_IMAGE_NOT_FOUND"
else
    fail "missing image: rc=$missing_rc output=$missing_json"
fi

set +e
empty_ps=$("$bin" --json ps -a 2>/dev/null)
empty_ps_rc=$?
set -e
if [[ $empty_ps_rc -eq 0 ]] && jq -e 'length == 0' >/dev/null 2>&1 <<<"$empty_ps"; then
    pass "ps -a --json is empty for a fresh store"
else
    fail "fresh ps -a: rc=$empty_ps_rc output=$empty_ps"
fi

set +e
missing_inspect=$("$bin" --json inspect no-such-container 2>/dev/null)
inspect_rc=$?
set -e
if [[ $inspect_rc -eq 125 ]] && jq -e '.error.code == "E_CONTAINER_NOT_FOUND"' >/dev/null 2>&1 <<<"$missing_inspect"; then
    pass "inspect of a missing container exits 125 with E_CONTAINER_NOT_FOUND"
else
    fail "missing inspect: rc=$inspect_rc output=$missing_inspect"
fi

set +e
missing_rm=$("$bin" --json rm no-such-container 2>/dev/null)
rm_rc=$?
set -e
if [[ $rm_rc -eq 125 ]] && jq -e '.error.code == "E_CONTAINER_NOT_FOUND"' >/dev/null 2>&1 <<<"$missing_rm"; then
    pass "rm of a missing container exits 125 with E_CONTAINER_NOT_FOUND"
else
    fail "missing rm: rc=$rm_rc output=$missing_rm"
fi

check_limit_error() {
    local label=$1
    shift
    set +e
    local output
    output=$("$bin" --json "$@" 2>/dev/null)
    local rc=$?
    set -e
    if [[ $rc -eq 125 ]] && jq -e '.error.code == "E_INVALID_ARGUMENT"' >/dev/null 2>&1 <<<"$output"; then
        pass "$label exits 125 with E_INVALID_ARGUMENT"
    else
        fail "$label: rc=$rc output=$output"
    fi
}

check_limit_error "zero memory limit" run --memory 0 alpine true
check_limit_error "swap without memory" run --memory-swap 64m alpine true
check_limit_error "swap smaller than memory" run --memory 32m --memory-swap 16m alpine true
check_limit_error "path-like container name" run --name ../escape alpine true

# 18.1/18.3: the resolver reads persisted network state without touching the
# host's .local domain or starting a DNS server.
mkdir -p "$VESSEL_ROOT/networks"
cat >"$VESSEL_ROOT/networks/dev.json" <<'JSON'
{
  "version": 1,
  "name": "br-dev",
  "subnet": "10.90.0.0/16",
  "gateway": "10.90.0.1",
  "prefix": 16,
  "next_host": 3,
  "allocations": {
    "container-id": {
      "address": "10.90.0.2",
      "host_if": "v0123456789ab",
      "container_if": "c0123456789ab",
      "hostname": "api",
      "name": "api",
      "ports": []
    }
  }
}
JSON
dns_json=$("$bin" --json network dns api.dev.vessel.local)
if jq -e '.address == "10.90.0.2" and .hostname == "api.dev.vessel.local"' >/dev/null 2>&1 <<<"$dns_json"; then
    pass "network dns resolves a .vessel.local name from persisted state"
else
    fail "network dns output was: $dns_json"
fi

set +e
dns_bad=$("$bin" --json network dns api.dev.example 2>/dev/null)
dns_bad_rc=$?
set -e
if [[ $dns_bad_rc -eq 125 ]] && jq -e '.error.code == "E_INVALID_ARGUMENT"' >/dev/null 2>&1 <<<"$dns_bad"; then
    pass "network dns rejects a non-.vessel.local name"
else
    fail "network dns invalid name: rc=$dns_bad_rc output=$dns_bad"
fi

# Exercise the external-handler lifecycle without requiring namespaces,
# cgroups, or a particular OCI runtime installation.
fake_root="$e2e_root/fake-handler"
fake_handler="$e2e_root/fake-handler-bin"
cat >"$fake_handler" <<'HANDLER'
#!/usr/bin/env bash
set -euo pipefail
root=$2
operation=$3
shift 3
mkdir -p "$root"
case "$operation" in
    create)
        [[ $1 == --bundle ]]
        bundle=$2
        id=$3
        printf 'create %s\n' "$id" >>"$root/operations.log"
        printf '%s' "$bundle" >"$root/$id.bundle"
        printf created >"$root/$id.status"
        ;;
    start)
        id=$1
        printf 'start %s\n' "$id" >>"$root/operations.log"
        printf running >"$root/$id.status"
        ;;
    state)
        id=$1
        status=$(cat "$root/$id.status")
        printf 'state %s %s\n' "$id" "$status" >>"$root/operations.log"
        exit_code=null
        signal=null
        [[ ! -f $root/$id.exit ]] || exit_code=$(cat "$root/$id.exit")
        [[ ! -f $root/$id.signal ]] || signal=$(cat "$root/$id.signal")
        bundle=$(cat "$root/$id.bundle")
        printf '{"status":"%s","pid":4242,"bundle":"%s","exit_code":%s,"signal":%s}\n' \
            "$status" "$bundle" "$exit_code" "$signal"
        ;;
    exec)
        [[ $1 == --process ]]
        process_file=$2
        id=$3
        test -s "$process_file"
        printf 'exec %s\n' "$id" >>"$root/operations.log"
        printf 'fake-handler exec\n'
        ;;
    kill)
        id=$1
        signal=$2
        printf 'kill %s %s\n' "$id" "$signal" >>"$root/operations.log"
        printf stopped >"$root/$id.status"
        printf 137 >"$root/$id.exit"
        printf 9 >"$root/$id.signal"
        ;;
    delete)
        id=$1
        printf 'delete %s\n' "$id" >>"$root/operations.log"
        rm -f "$root/$id.status" "$root/$id.bundle" "$root/$id.exit" "$root/$id.signal"
        ;;
    *)
        echo "unknown operation: $operation" >&2
        exit 2
        ;;
esac
HANDLER
chmod +x "$fake_handler"

export VESSEL_RUNTIME_HANDLER_BIN="$e2e_root/missing-handler"
export VESSEL_RUNTIME_HANDLER_ROOT="$fake_root"
export VESSEL_ROOTLESS=0
export VESSEL_SOCKET="$e2e_root/handler.sock"
start_handler_daemon() {
    "$VESSELD_BIN" >"$e2e_root/handler-daemon.log" 2>&1 &
    handler_daemon_pid=$!
    for _ in $(seq 1 100); do
        [[ -S $VESSEL_SOCKET ]] && return 0
        sleep 0.05
    done
    fail "test daemon did not start: $(cat "$e2e_root/handler-daemon.log")"
    return 1
}
start_handler_daemon
set +e
missing_handler_run=$("$bin" run -d --name missing-handler --network none --no-init \
    --seccomp unconfined alpine /bin/true 2>&1)
missing_handler_rc=$?
set -e
"$bin" daemon stop >/dev/null 2>&1 || true
wait "$handler_daemon_pid" 2>/dev/null || true
handler_daemon_pid=
if [[ $missing_handler_rc -ne 0 ]] \
    && grep -qi 'cannot execute OCI runtime' <<<"$missing_handler_run"; then
    pass "configured missing handler fails closed instead of using native runtime"
else
    fail "missing handler: rc=$missing_handler_rc output=$missing_handler_run"
fi

export VESSEL_RUNTIME_HANDLER_BIN="$fake_handler"
start_handler_daemon
if run_handler=$("$bin" run -d --name handler-container --network none --no-init \
    --seccomp unconfined alpine /bin/true 2>&1); then
    pass "fake external handler creates and starts a container"
else
    fail "fake handler run failed: $run_handler"
fi

exec_output=$("$bin" exec handler-container /bin/true 2>&1)
if grep -q 'fake-handler exec' <<<"$exec_output"; then
    pass "fake external handler receives exec"
else
    fail "fake handler exec output: $exec_output"
fi

kill -9 "$handler_daemon_pid"
wait "$handler_daemon_pid" 2>/dev/null || true
handler_daemon_pid=
sleep 0.2
start_handler_daemon
exec_after_restart=$("$bin" exec handler-container /bin/true 2>&1)
if grep -q 'fake-handler exec' <<<"$exec_after_restart"; then
    pass "external container survives daemon restart and exec still works"
else
    fail "external exec after restart: $exec_after_restart"
fi

if "$bin" kill handler-container >/dev/null 2>&1; then
    pass "kill is routed to the external handler"
else
    fail "external handler kill failed"
fi
container_id=$(sed -n 's/^create //p' "$fake_root/operations.log" | head -1)
deleted=0
for _ in $(seq 1 50); do
    if grep -q "^delete $container_id$" "$fake_root/operations.log"; then
        deleted=1
        break
    fi
    sleep 0.1
done
if [[ $deleted -eq 1 ]]; then
    pass "external kill is observed by the shim and triggers handler delete"
else
    fail "external kill did not trigger handler delete: $(cat "$fake_root/operations.log")"
fi

if grep -q '^create ' "$fake_root/operations.log" \
    && grep -q '^start ' "$fake_root/operations.log" \
    && grep -q '^exec ' "$fake_root/operations.log" \
    && grep -q '^kill .* KILL$' "$fake_root/operations.log" \
    && grep -q "^delete $container_id$" "$fake_root/operations.log"; then
    pass "fake handler observed create/start/exec/kill/delete"
else
    fail "fake handler lifecycle log is incomplete: $(cat "$fake_root/operations.log")"
fi
"$bin" daemon stop >/dev/null 2>&1 || true
wait "$handler_daemon_pid" 2>/dev/null || true
handler_daemon_pid=

if [[ $failures -ne 0 ]]; then
    echo "e2e: $failures check(s) failed" >&2
    exit 1
fi
echo "e2e: all checks passed"
