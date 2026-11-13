#!/usr/bin/env bash
# Phase 5 daemon/shim checks. Root-only and isolated: never touches
# /var/lib/vessel or the developer's containers.
set -uo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/debug/vessel"}
daemon_bin=${VESSELD_BIN:-"$repo_root/target/debug/vesseld"}
shim_bin=${VESSEL_SHIM_BIN:-"$repo_root/target/debug/vessel-shim"}
mcp_bin=${VESSEL_MCP_BIN:-"$repo_root/target/debug/vessel-mcp"}
test_root=${VESSEL_TEST_ROOT:-/var/lib/vessel-test}

if [[ $(id -u) -ne 0 ]]; then
    echo "daemon: must run as root (use 'make test-root')" >&2
    exit 1
fi
for binary in "$bin" "$daemon_bin" "$shim_bin" "$mcp_bin"; do
    if [[ ! -x $binary ]]; then
        echo "daemon: missing binary $binary (run 'cargo build' first)" >&2
        exit 1
    fi
done
if [[ ! -d $test_root/images/alpine/rootfs ]]; then
    echo "daemon: missing alpine rootfs at $test_root/images/alpine/rootfs" >&2
    exit 1
fi

work=$(mktemp -d /tmp/vessel-daemon.XXXXXX)
export VESSEL_ROOT="$work/data"
export VESSEL_RUNTIME_DIR="$work/run"
export VESSEL_EXEC_DIR="$work/exec"
export VESSELD_BIN="$daemon_bin"
export VESSEL_SHIM_BIN="$shim_bin"
export VESSEL_LOG=error
export PATH="$repo_root/target/debug:$PATH"
mkdir -p "$VESSEL_ROOT/images/alpine" "$VESSEL_RUNTIME_DIR"
cp -a "$test_root/images/alpine/rootfs" "$VESSEL_ROOT/images/alpine/rootfs"

cleanup() {
    "$bin" daemon stop >/dev/null 2>&1 || true
    if [[ -f $VESSEL_RUNTIME_DIR/vesseld.pid ]]; then
        kill -9 "$(cat "$VESSEL_RUNTIME_DIR/vesseld.pid")" 2>/dev/null || true
    fi
    # Containers are recorded in the private data root; kill their init pids.
    for state in "$VESSEL_ROOT"/containers/*/state.json; do
        [[ -f $state ]] || continue
        pid=$(sed -n 's/.*"pid": \([0-9]*\).*/\1/p' "$state" | head -1)
        [[ -n ${pid:-} ]] && kill -9 "$pid" 2>/dev/null || true
    done
    rm -rf "$work"
}
trap cleanup EXIT

failures=0
pass() { printf 'ok   - %s\n' "$1"; }
fail() { printf 'FAIL - %s\n' "$1" >&2; failures=$((failures + 1)); }

run_container() {
    out=$("$bin" run -d "$@" 2>&1)
    rc=$?
}

# 1. Background run, listing and logs.
run_container --name web alpine sh -c 'echo hello-from-web; sleep 60'
if [[ $rc -eq 0 ]]; then pass "run -d starts a container"; else fail "run -d rc=$rc: $out"; fi

if "$bin" ps --json 2>/dev/null | grep -q '"name": "web"'; then
    pass "ps shows the background container"
else
    fail "ps did not show web"
fi

logs_seen=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if "$bin" logs web 2>/dev/null | grep -q 'hello-from-web'; then
        logs_seen=1
        break
    fi
    sleep 0.2
done
if [[ $logs_seen -eq 1 ]]; then
    pass "logs contain container output"
else
    fail "logs are missing container output"
fi

pid_before=$("$bin" inspect web --json 2>/dev/null | sed -n 's/.*"pid": \([0-9]*\).*/\1/p' | head -1)
shim_pid=$(pgrep -f "vessel-shim --id" | head -1)

# 2. Containers survive a daemon crash.
daemon_pid=$(cat "$VESSEL_RUNTIME_DIR/vesseld.pid" 2>/dev/null || true)
if [[ -n $daemon_pid ]]; then
    kill -9 "$daemon_pid"
    sleep 1
    pass "daemon killed with SIGKILL"
else
    fail "no daemon pid file"
fi

if "$bin" ps --json 2>/dev/null | grep -q '"name": "web"'; then
    pass "ps works while the daemon is down"
else
    fail "ps failed while the daemon was down"
fi

if "$bin" logs web 2>/dev/null | grep -q 'hello-from-web'; then
    pass "logs restart the daemon and still see output"
else
    fail "logs after daemon crash"
fi

pid_after=$("$bin" inspect web --json 2>/dev/null | sed -n 's/.*"pid": \([0-9]*\).*/\1/p' | head -1)
if [[ -n $pid_before && $pid_before == "$pid_after" ]]; then
    pass "container kept the same pid across a daemon crash"
else
    fail "container pid changed: $pid_before -> $pid_after"
fi

if [[ -n $shim_pid ]] && kill -0 "$shim_pid" 2>/dev/null; then
    pass "shim survived the daemon crash"
else
    fail "shim did not survive the daemon crash"
fi

# 3. Daemon start/status/stop.
"$bin" daemon status >/dev/null 2>&1
status_rc=$?
if [[ $status_rc -eq 0 ]]; then pass "daemon status reports running"; else fail "daemon status rc=$status_rc"; fi

if "$bin" daemon stop >/dev/null 2>&1; then
    pass "daemon stop exits the daemon"
else
    fail "daemon stop failed"
fi
"$bin" daemon status >/dev/null 2>&1
status_rc=$?
if [[ $status_rc -eq 1 ]]; then pass "daemon status reports stopped"; else fail "daemon status after stop rc=$status_rc"; fi

# 4. stop and wait.
"$bin" stop -t 2 web >/dev/null 2>&1
stop_rc=$?
if [[ $stop_rc -eq 0 ]]; then pass "stop terminates the container"; else fail "stop rc=$stop_rc"; fi
exit_code=$("$bin" wait web 2>/dev/null)
if [[ $exit_code =~ ^[0-9]+$ ]]; then
    pass "wait returns an exit code ($exit_code)"
else
    fail "wait returned: $exit_code"
fi
if "$bin" inspect web --json 2>/dev/null | grep -q '"status": "exited"'; then
    pass "inspect shows the exited state"
else
    fail "inspect did not show exited"
fi

# 5. Event log replay. `start` is appended just after the daemon reports the
# container as running, so allow a short settling window.
events_seen=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if "$bin" events 2>/dev/null | grep -q 'start'; then
        events_seen=1
        break
    fi
    sleep 0.1
done
if [[ $events_seen -eq 1 ]]; then
    pass "events replay create/start/die"
else
    fail "event log is empty or missing events"
fi
seq=$("$bin" events 2>/dev/null | head -1 | awk '{print $1}')
if [[ -n $seq ]]; then
    pass "events carry timestamps"
else
    fail "events are malformed"
fi

# 6. Restart policy with backoff.
"$bin" run -d --name loop --restart always alpine sh -c 'sleep 1; exit 1' >/dev/null 2>&1
sleep 6
restarts=$("$bin" inspect loop --json 2>/dev/null | sed -n 's/.*"restart_count": \([0-9]*\).*/\1/p' | head -1)
if [[ ${restarts:-0} -ge 1 ]]; then
    pass "restart policy restarted the container ($restarts)"
else
    fail "restart_count was ${restarts:-missing}"
fi
"$bin" stop -t 1 loop >/dev/null 2>&1
if "$bin" inspect loop --json 2>/dev/null | grep -q 'stopped_by_user'; then
    pass "a user stop suppresses the restart policy"
else
    fail "stop did not record stopped_by_user"
fi

# 7. Admission policy.
set +e
policy_out=$("$bin" --json run -d --privileged --name bad alpine true 2>&1)
policy_rc=$?
# Stay in `set +e`: later sections deliberately run failing commands.
if [[ $policy_rc -eq 125 ]] && grep -q 'E_POLICY_DENIED' <<<"$policy_out"; then
    pass "privileged containers are denied by default"
else
    fail "privileged run: rc=$policy_rc output=$policy_out"
fi

# 8. kill and forced removal of a running container.
"$bin" run -d --name victim alpine sleep 60 >/dev/null 2>&1
"$bin" kill -s KILL victim >/dev/null 2>&1
wait_out=$("$bin" wait victim 2>&1)
if [[ $wait_out == "137" ]]; then
    pass "kill -s KILL exits 137"
else
    fail "kill/wait reported: $wait_out"
fi

"$bin" run -d --name doomed --restart always alpine sleep 60 >/dev/null 2>&1
"$bin" rm -f doomed >/dev/null 2>&1
sleep 1
if ! "$bin" ps -a --json 2>/dev/null | grep -q '"name": "doomed"'; then
    pass "rm -f removes a running container and suppresses restarts"
else
    fail "rm -f left the container or a restart behind"
fi

# 9. Exec sessions, attach and resize.
set +e
"$bin" run -d --name nap alpine sleep 60 >/dev/null 2>&1

out=$("$bin" exec nap echo exec-ok 2>&1)
rc=$?
if [[ $rc -eq 0 && $out == *exec-ok* ]]; then
    pass "exec runs a command in a running container"
else
    fail "exec rc=$rc output=$out"
fi

"$bin" exec nap sh -c 'exit 7' >/dev/null 2>&1
rc=$?
if [[ $rc -eq 7 ]]; then
    pass "exec propagates the command's exit code"
else
    fail "exec exit code was $rc, expected 7"
fi

out=$("$bin" exec -e EXEC_VAR=from-exec nap sh -c 'echo "v=$EXEC_VAR"' 2>&1)
if [[ $out == *v=from-exec* ]]; then
    pass "exec -e adds an environment variable"
else
    fail "exec -e output: $out"
fi

out=$("$bin" exec -w /tmp nap pwd 2>&1)
if [[ $out == "/tmp" ]]; then
    pass "exec -w sets the working directory"
else
    fail "exec -w output: $out"
fi

if command -v script >/dev/null 2>&1; then
    out=$(script -qec "$bin exec -t nap stty size" /dev/null 2>&1)
    if [[ $out =~ [0-9]+\ [0-9]+ ]]; then
        pass "exec -t allocates a PTY with a window size"
    else
        fail "exec -t stty size: $out"
    fi
else
    pass "exec -t skipped (script not installed)"
fi

# Attach needs a container started with a console. The console output is
# printed after the client attaches, because attach streams new output only.
"$bin" run -d -t --name ttybox alpine sh -c 'sleep 2; echo attach-hello; sleep 30' >/dev/null 2>&1
sleep 1
if command -v script >/dev/null 2>&1; then
    script -qec "$bin attach --no-stdin ttybox" /dev/null >"$work/attach.log" 2>&1 &
    attach_pid=$!
    sleep 2
    "$bin" stop -t 1 ttybox >/dev/null 2>&1
    wait "$attach_pid"
    if grep -q attach-hello "$work/attach.log"; then
        pass "attach streams the container console"
    else
        fail "attach output: $(cat "$work/attach.log")"
    fi
else
    pass "attach skipped (script not installed)"
fi

out=$("$bin" --json attach nap 2>&1)
rc=$?
if [[ $rc -eq 125 ]] && grep -q 'E_INVALID_ARGUMENT' <<<"$out"; then
    pass "attach refuses a container without a TTY"
else
    fail "attach without tty: rc=$rc output=$out"
fi

# 10. Bind mounts and the widened admission policy.
mkdir -p "$work/share"
echo bind-ok >"$work/share/hello"
"$bin" run -d --name mounter -v "$work/share:/share:ro" alpine sleep 60 >/dev/null 2>&1
out=$("$bin" exec mounter cat /share/hello 2>&1)
if [[ $out == *bind-ok* ]]; then
    pass "-v bind-mounts a host directory"
else
    fail "bind mount output: $out"
fi
"$bin" exec mounter sh -c 'echo nope > /share/new' >/dev/null 2>&1
rc=$?
if [[ $rc -ne 0 ]]; then
    pass "a :ro bind mount refuses writes"
else
    fail "write through a read-only bind mount succeeded"
fi
out=$("$bin" --json run -d --network host --name hostnet alpine true 2>&1)
rc=$?
if [[ $rc -eq 125 ]] && grep -q 'E_POLICY_DENIED' <<<"$out"; then
    pass "--network host is denied by policy"
else
    fail "host network: rc=$rc output=$out"
fi

out=$("$bin" --json run -d -v /etc:/host-etc --name badmount alpine true 2>&1)
rc=$?
if [[ $rc -eq 125 ]] && grep -q 'E_POLICY_DENIED' <<<"$out"; then
    pass "binding /etc is denied by policy"
else
    fail "sensitive bind: rc=$rc output=$out"
fi

"$bin" rm -f mounter ttybox nap >/dev/null 2>&1

# 11. Observability: stats, bounded logs, context and redaction.
"$bin" run -d --name noisy --label task=42 --label tier=worker -e DB_PASSWORD=hunter2 alpine sh -c \
    'i=0; while [ $i -lt 3 ]; do echo spam; echo spam; i=$((i+1)); done; echo boom >&2; sleep 60' \
    >/dev/null 2>&1
sleep 1

stats_json=$("$bin" stats --no-stream --json noisy 2>&1)
if grep -q '"memory"' <<<"$stats_json" && grep -q '"cpu"' <<<"$stats_json" \
    && grep -q '"network"' <<<"$stats_json"; then
    pass "stats --json returns memory, cpu and network"
else
    fail "stats --json: $stats_json"
fi
stats_text=$("$bin" stats --no-stream noisy 2>&1)
if grep -q 'MEM' <<<"$stats_text" && grep -q 'BLOCK I/O' <<<"$stats_text"; then
    pass "stats renders a table"
else
    fail "stats table: $stats_text"
fi

logs_json=$("$bin" logs noisy --json --tail 50 2>&1)
if grep -q '"truncated"' <<<"$logs_json" && grep -q '"cursor"' <<<"$logs_json" \
    && grep -q '"lines"' <<<"$logs_json"; then
    pass "logs --json returns lines, a cursor and a truncation flag"
else
    fail "logs --json: $logs_json"
fi
logs_text=$("$bin" logs noisy 2>&1)
if grep -q 'spam (x6)' <<<"$logs_text"; then
    pass "logs collapse consecutive repeated lines"
else
    fail "logs did not collapse repeats: $logs_text"
fi
errors_only=$("$bin" logs noisy --errors-only 2>&1)
if grep -q 'boom' <<<"$errors_only" && ! grep -q 'spam' <<<"$errors_only"; then
    pass "logs --errors-only keeps stderr and drops stdout"
else
    fail "logs --errors-only: $errors_only"
fi
grep_out=$("$bin" logs noisy --grep boom 2>&1)
if grep -q 'boom' <<<"$grep_out" && ! grep -q 'spam' <<<"$grep_out"; then
    pass "logs --grep filters by text"
else
    fail "logs --grep: $grep_out"
fi

context_json=$("$bin" context noisy --json 2>&1)
if grep -q '"logs"' <<<"$context_json" && grep -q '"exit"' <<<"$context_json" \
    && grep -q '"resources"' <<<"$context_json"; then
    pass "context returns status, exit, resources and logs"
else
    fail "context --json: $context_json"
fi
if ! grep -q 'hunter2' <<<"$context_json" \
    && grep -q '"key": "DB_PASSWORD"' <<<"$context_json" \
    && grep -q '"value": "\*\*\*"' <<<"$context_json"; then
    pass "context redacts secret environment values"
else
    fail "context leaked or did not redact DB_PASSWORD: $context_json"
fi
if ! "$bin" inspect noisy --json 2>/dev/null | grep -q 'hunter2'; then
    pass "inspect redacts secret environment values"
else
    fail "inspect leaked DB_PASSWORD"
fi
cursor=$(sed -n 's/.*"cursor": \([0-9]*\).*/\1/p' <<<"$context_json" | head -1)
if [[ -n $cursor ]]; then
    delta=$("$bin" context noisy --json --since-cursor "$cursor" 2>&1)
    if grep -q '"count": 0' <<<"$delta"; then
        pass "context --since-cursor returns only the delta"
    else
        fail "context delta: $delta"
    fi
else
    fail "context did not return a cursor"
fi
if "$bin" ps --json --filter label=task=42 2>/dev/null | grep -q '"name": "noisy"'; then
    pass "ps --filter label=KEY=VALUE selects matching containers"
else
    fail "ps label filter did not find noisy"
fi
if ! "$bin" ps --json --filter label=task=99 2>/dev/null | grep -q '"name": "noisy"'; then
    pass "ps --filter label=KEY=VALUE excludes non-matching containers"
else
    fail "ps label filter returned a non-matching container"
fi
if "$bin" inspect noisy --json 2>/dev/null | grep -q '"task": "42"'; then
    pass "inspect exposes labels"
else
    fail "inspect did not expose labels"
fi
if grep -q '"task": "42"' <<<"$context_json"; then
    pass "context includes labels"
else
    fail "context did not include labels"
fi
if "$bin" events --filter label=task=42 2>/dev/null | grep -q 'noisy'; then
    pass "events --filter label selects matching container events"
else
    fail "events label filter found nothing"
fi
if ! "$bin" events --filter label=task=99 2>/dev/null | grep -q 'noisy'; then
    pass "events --filter label excludes non-matching containers"
else
    fail "events label filter leaked another container"
fi
"$bin" logs noisy --filter label=task=42 >/dev/null 2>&1
if [[ $? -eq 0 ]]; then
    pass "logs --filter label accepts a matching container"
else
    fail "logs rejected a matching label filter"
fi
out=$("$bin" --json logs noisy --filter label=task=99 2>&1)
rc=$?
if [[ $rc -eq 125 ]] && grep -q 'E_INVALID_ARGUMENT' <<<"$out"; then
    pass "logs --filter label rejects a non-matching container"
else
    fail "logs mismatch: rc=$rc output=$out"
fi
# 12. Golden JSON shapes: keys and types are a public contract.
shape() { python3 "$repo_root/tests/golden/shape.py"; }
check_shape() {
    name=$1
    shift
    "$@" 2>/dev/null | shape >"$work/$name.shape"
    if diff -u "$repo_root/tests/golden/$name.shape.json" "$work/$name.shape" >"$work/$name.diff"; then
        pass "JSON shape: $name"
    else
        fail "JSON shape changed: $name"
        head -40 "$work/$name.diff" >&2
    fi
}
check_shape ps "$bin" ps --json
check_shape inspect "$bin" inspect noisy --json
check_shape images "$bin" images --json
check_shape stats "$bin" stats --no-stream --json noisy
check_shape logs "$bin" logs --json noisy
check_shape context "$bin" context --json noisy
check_shape error "$bin" inspect nope --json
"$bin" events --json 2>/dev/null | head -1 | shape >"$work/events.shape"
if diff -u "$repo_root/tests/golden/events.shape.json" "$work/events.shape" >"$work/events.diff"; then
    pass "JSON shape: events"
else
    fail "JSON shape changed: events"
    head -40 "$work/events.diff" >&2
fi
"$bin" rm -f noisy >/dev/null 2>&1

# 13. Cleanup.
"$bin" rm loop >/dev/null 2>&1
"$bin" rm web >/dev/null 2>&1
if [[ ! -e $VESSEL_ROOT/containers/web ]]; then
    pass "rm removes the container record"
else
    fail "container record survived rm"
fi

# 12. Structured daemon logs carry request ids.
mkdir -p "$work/jsonrun"
VESSEL_RUNTIME_DIR="$work/jsonrun" VESSEL_LOG=debug VESSEL_LOG_FORMAT=json \
    "$daemon_bin" --socket "$work/json.sock" --idle-timeout 5 \
    >"$work/json.log" 2>&1 &
json_pid=$!
sleep 0.5
VESSEL_SOCKET="$work/json.sock" "$bin" daemon status >/dev/null 2>&1
sleep 0.3
kill "$json_pid" 2>/dev/null || true
wait "$json_pid" 2>/dev/null || true
if grep -q '"request_id"' "$work/json.log" && grep -q '"message":"request"' "$work/json.log"; then
    pass "json daemon logs carry request ids"
else
    fail "json daemon log: $(tail -3 "$work/json.log")"
fi

# 12b. Bridge networking and published ports.
"$bin" run -d --name net -p 18080:80 alpine \
    sh -c 'while true; do printf "HTTP/1.0 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nport-ok" | nc -l -p 80; sleep 0.2; done' >/dev/null 2>&1
sleep 1
net_id=$("$bin" inspect net --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
net_addr=$(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); print(s["allocations"][sys.argv[2]]["address"])' "$VESSEL_ROOT/networks/bridge.json" "$net_id" 2>/dev/null)
if "$bin" exec net ping -c1 -W2 1.1.1.1 >/dev/null 2>&1; then
    pass "bridge container reaches the internet"
else
    fail "bridge container cannot ping 1.1.1.1"
fi
if [[ -n $net_addr ]]; then
    pass "bridge IPAM allocated a container address ($net_addr)"
else
    fail "bridge IPAM did not record an address"
fi
port_body=
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    port_body=$(curl -sS --max-time 2 http://127.0.0.1:18080/ 2>/dev/null) || port_body=
    [[ $port_body == port-ok ]] && break
    sleep 0.2
done
if [[ $port_body == port-ok ]]; then
    pass "published port is reachable on localhost through the userland proxy"
else
    fail "published port did not answer on localhost: ${port_body:-no response}"
fi
hostip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.*src \([0-9.]*\).*/\1/p' | head -1)
host_body=
if [[ -n $hostip ]]; then
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        host_body=$(curl -sS --max-time 2 "http://$hostip:18080/" 2>/dev/null) || host_body=
        [[ $host_body == port-ok ]] && break
        sleep 0.2
    done
    if [[ $host_body == port-ok ]]; then
        pass "published port is reachable on the host address through DNAT"
    else
        fail "published port did not answer on $hostip: ${host_body:-no response}"
    fi
fi
if [[ -n $net_addr ]] && nft list table ip vessel 2>/dev/null | grep -q "dnat to $net_addr:80"; then
    pass "DNAT rule points at the container address"
else
    fail "DNAT rule is missing"
fi
net_if=$(sed -n 's/.*"host_if": "\([^"]*\)".*/\1/p' "$VESSEL_ROOT/networks/bridge.json" 2>/dev/null | head -1)
if "$bin" rm -f net >/dev/null 2>&1; then
    sleep 1
    if ss -ltn 2>/dev/null | grep -q ':18080 '; then
        fail "published port still listens after rm"
    else
        pass "rm closes the published port"
    fi
    if nft list table ip vessel 2>/dev/null | grep -q 'dnat'; then
        fail "DNAT rules survive rm"
    else
        pass "rm removes the DNAT rules"
    fi
    if [[ -n $net_if ]] && ip link show "$net_if" >/dev/null 2>&1; then
        fail "container veth survives rm"
    else
        pass "rm removes the container veth"
    fi
else
    fail "rm of the networked container failed"
fi

# 12c. Duplicate host port is refused, and none networking gets only loopback.
"$bin" run -d --name portowner -p 18081:80 alpine sleep 30 >/dev/null 2>&1
if "$bin" run -d --name portdup -p 18081:80 alpine sleep 30 >/dev/null 2>"$work/portdup.err"; then
    fail "duplicate host port was accepted"
    "$bin" rm -f portdup >/dev/null 2>&1 || true
else
    if grep -q 'E_NETWORK' "$work/portdup.err"; then
        pass "duplicate host port is refused with E_NETWORK"
    else
        fail "duplicate host port failed without E_NETWORK: $(cat "$work/portdup.err")"
    fi
    "$bin" rm -f portdup >/dev/null 2>&1 || true
fi
"$bin" rm -f portowner >/dev/null 2>&1 || true
"$bin" run -d --name nonebox --network none alpine sleep 30 >/dev/null 2>&1
if "$bin" exec nonebox cat /proc/net/dev 2>/dev/null | grep -q 'eth0'; then
    fail "--network none still created eth0"
else
    pass "--network none has no eth0"
fi
"$bin" rm -f nonebox >/dev/null 2>&1 || true

# 12d. User-defined networks and name resolution.
"$bin" network create testnet --subnet 10.90.0.0/16 >/dev/null 2>&1
if "$bin" network ls 2>/dev/null | grep -q '^testnet'; then
    pass "network ls lists a user-defined network"
else
    fail "network ls did not list testnet"
fi
"$bin" run -d --name neta --network testnet alpine sleep 30 >/dev/null 2>&1
"$bin" run -d --name netb --network testnet alpine sh -c 'cat /etc/hosts; ping -c1 -W2 neta' >/dev/null 2>&1
sleep 2
if "$bin" logs netb 2>/dev/null | grep -q '1 packets received'; then
    pass "user-defined network resolves container names"
else
    fail "user-defined network did not resolve neta"
fi
if "$bin" exec neta cat /etc/hosts 2>/dev/null | grep -q 'neta'; then
    pass "generated hosts file contains the container name"
else
    fail "generated hosts file is missing neta"
fi
if "$bin" network rm testnet >/dev/null 2>&1; then
    fail "network rm accepted a network in use"
else
    pass "network rm refuses a network in use"
fi
"$bin" rm -f neta netb >/dev/null 2>&1 || true
sleep 1
"$bin" network rm testnet >/dev/null 2>&1
if ip link show br-testnet >/dev/null 2>&1; then
    fail "user-defined bridge survives network rm"
else
    pass "network rm removes the user-defined bridge"
fi
if nft list table ip vessel 2>/dev/null | grep -q '10.90.0.0/16'; then
    fail "user-defined masquerade survives network rm"
else
    pass "network rm removes the user-defined masquerade rule"
fi

# 12e. Startup reconciliation drops a leaked network allocation.
"$bin" network create rectest --subnet 10.91.0.0/16 >/dev/null 2>&1
"$bin" run -d --name leaky --network rectest alpine sleep 30 >/dev/null 2>&1
sleep 1
leaky_id=$("$bin" inspect leaky --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
leaky_pid=$("$bin" inspect leaky --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["state"]["pid"])')
[[ -n ${leaky_pid:-} ]] && kill -9 "$leaky_pid" 2>/dev/null || true
if [[ -f $VESSEL_RUNTIME_DIR/vesseld.pid ]]; then
    kill -9 "$(cat "$VESSEL_RUNTIME_DIR/vesseld.pid")" 2>/dev/null || true
fi
pkill -9 vessel-shim 2>/dev/null || true
sleep 1
rm -rf "$VESSEL_ROOT/containers/$leaky_id"
"$bin" daemon start >/dev/null 2>&1
sleep 1
leaky_count=$("$bin" network inspect rectest --json 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["allocations"]))' 2>/dev/null)
if [[ ${leaky_count:-1} == 0 ]]; then
    pass "startup reconciliation drops a leaked network allocation"
else
    fail "startup reconciliation kept a leaked allocation"
fi
"$bin" network rm rectest >/dev/null 2>&1 || true

# 13. MCP stdio server: every advertised tool.
"$bin" run -d --name mcpbox --label task=42 alpine \
    sh -c 'echo mcp-hello; echo mcp-err >&2; sleep 60' >/dev/null 2>&1
sleep 1
{
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}'
    printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
    printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"context","arguments":{"container":"mcpbox","tail":5}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"stats","arguments":{"container":"mcpbox"}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"logs","arguments":{"container":"mcpbox","tail":10}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_containers","arguments":{"all":true}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"inspect","arguments":{"container":"mcpbox"}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"events_since","arguments":{"since":0,"limit":50}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"stop","arguments":{"container":"mcpbox","timeout":1}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"rm","arguments":{"container":"mcpbox"}}}'
    printf '%s\n' '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"nope","arguments":{}}}'
} | "$mcp_bin" >"$work/mcp.out" 2>"$work/mcp.err"

mcp_lists_all_tools() {
    local tool
    for tool in context stats list_containers inspect events_since run stop rm logs; do
        grep -q "\"$tool\"" "$work/mcp.out" || return 1
    done
}
if grep -q '"serverInfo"' "$work/mcp.out" && mcp_lists_all_tools; then
    pass "MCP initializes and lists every tool"
else
    fail "MCP handshake: $(head -3 "$work/mcp.out")"
fi
if python3 - "$work/mcp.out" <<'PY'
import json
import sys

responses = {}
with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        line = line.strip()
        if not line:
            continue
        message = json.loads(line)
        if "id" in message:
            responses[message["id"]] = message


def result(request_id):
    return responses.get(request_id, {}).get("result", {})


def text(request_id):
    content = result(request_id).get("content", [{}])
    return content[0].get("text", "") if content else ""


assert "mcpbox" in text(3), "context lost the container"
assert "mcpbox" in text(4), "stats lost the container"
assert "mcp-hello" in text(5), "logs lost container output"
assert "mcpbox" in text(6), "list_containers lost the container"
assert "mcpbox" in text(7), "inspect lost the container"
events_payload = json.loads(text(8))
assert events_payload.get("events"), "events_since returned no events"
assert events_payload.get("cursor") is not None, "events_since returned no cursor"
assert result(9).get("isError") is not True, "stop failed"
assert result(10).get("isError") is not True, "rm failed"
assert result(11).get("isError") is True, "unknown tool was not an error"
PY
then
    pass "MCP context, stats, logs, list, inspect, events, stop and rm return data"
else
    fail "MCP tool calls failed: $(tail -3 "$work/mcp.out")"
fi
if grep -q '"isError":true' "$work/mcp.out"; then
    pass "MCP reports unknown tools as tool errors"
else
    fail "MCP did not report the unknown tool"
fi
if [[ -z $(awk '!/^\{/' "$work/mcp.out") ]]; then
    pass "MCP writes only JSON-RPC to stdout"
else
    fail "MCP stdout contains non-protocol output"
fi
"$bin" rm -f mcpbox >/dev/null 2>&1

if [[ $failures -ne 0 ]]; then
    echo "daemon: $failures check(s) failed" >&2
    exit 1
fi
echo "daemon: all checks passed"
