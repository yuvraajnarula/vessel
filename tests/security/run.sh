#!/usr/bin/env bash
# Adversarial isolation checks (roadmap 3.9). Every check runs a command inside
# a container and asserts that the forbidden operation is refused. Root-only:
# run through `make test-root`.
set -uo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/debug/vessel"}
test_root=${VESSEL_ROOT:-/var/lib/vessel-test}

if [[ $(id -u) -ne 0 ]]; then
    echo "security: must run as root (use 'make test-root')" >&2
    exit 1
fi
if [[ ! -x "$bin" ]]; then
    echo "security: binary not found at $bin (run 'cargo build' first)" >&2
    exit 1
fi
if [[ ! -d "$test_root/images/alpine/rootfs" ]]; then
    echo "security: missing alpine rootfs at $test_root/images/alpine/rootfs" >&2
    exit 1
fi

export VESSEL_ROOT="$test_root"
export VESSEL_LOG=error

failures=0
pass() { printf 'ok   - %s\n' "$1"; }
fail() { printf 'FAIL - %s\n' "$1" >&2; failures=$((failures + 1)); }

# Runs a container and captures combined output. Sets `out` and `rc`.
in_container() {
    out=$("$bin" run --rm "$@" 2>&1)
    rc=$?
}

expect_contains() {
    local label=$1 pattern=$2
    shift 2
    in_container "$@"
    if [[ $rc -ne 0 ]] && grep -qiE "$pattern" <<<"$out"; then
        pass "$label"
    else
        fail "$label (rc=$rc, output: $out)"
    fi
}

# 1. Default capability, no-new-privs and seccomp state.
in_container alpine /bin/sh -c 'grep -E "^(CapEff|CapBnd|NoNewPrivs|Seccomp):" /proc/self/status'
if [[ $rc -eq 0 ]] &&
    grep -q 'CapEff:[[:space:]]*00000000a80425fb' <<<"$out" &&
    grep -q 'CapBnd:[[:space:]]*00000000a80425fb' <<<"$out" &&
    grep -q 'NoNewPrivs:[[:space:]]*1' <<<"$out" &&
    grep -q 'Seccomp:[[:space:]]*2' <<<"$out"; then
    pass "default profile has 14 capabilities, no_new_privs and a seccomp filter"
else
    fail "default security profile is wrong: $out"
fi

# 2. No CAP_SYS_ADMIN: mount(2) must fail.
expect_contains "mounting a tmpfs is refused" 'permission denied|operation not permitted' \
    alpine mount -t tmpfs x /tmp

# 3. Masked kernel interfaces.
in_container alpine /bin/sh -c 'cat /proc/kcore'
if [[ $rc -eq 0 && -z "$out" ]]; then
    pass "/proc/kcore is masked"
else
    fail "/proc/kcore leaked data (rc=$rc, output: $out)"
fi

in_container alpine /bin/sh -c 'cat /proc/keys'
if [[ -z "$out" ]]; then
    pass "/proc/keys is masked"
else
    fail "/proc/keys leaked data: $out"
fi

# 4. Read-only /proc/sys and sysrq-trigger.
expect_contains "writing /proc/sysrq-trigger is refused" 'read-only file system' \
    alpine /bin/sh -c 'echo b > /proc/sysrq-trigger'
expect_contains "writing /proc/sys is refused" 'read-only file system' \
    alpine /bin/sh -c 'echo 1 > /proc/sys/kernel/panic'

# 5. Seccomp blocks namespace creation.
expect_contains "unshare is blocked by seccomp" 'operation not permitted' \
    alpine unshare -U true

# 6. Network namespace contains only loopback.
in_container alpine ip link
if [[ $rc -eq 0 ]] && grep -q 'lo:' <<<"$out" && ! grep -qE 'eth[0-9]|wl[0-9]' <<<"$out"; then
    pass "network namespace contains only loopback"
else
    fail "unexpected network interfaces: $out"
fi

# 7. Read-only rootfs still allows the conventional writable mounts.
expect_contains "--read-only refuses rootfs writes" 'read-only file system' \
    --read-only alpine touch /x
in_container --read-only alpine /bin/sh -c 'touch /tmp/ok && echo writable'
if [[ $rc -eq 0 && "$out" == *writable* ]]; then
    pass "--read-only keeps /tmp writable"
else
    fail "--read-only /tmp is not writable (rc=$rc, output: $out)"
fi

# 8. Capability selection.
in_container --cap-drop ALL --cap-add CHOWN alpine /bin/sh -c 'grep CapEff /proc/self/status'
if [[ $rc -eq 0 ]] && grep -q 'CapEff:[[:space:]]*0000000000000001' <<<"$out"; then
    pass "--cap-drop ALL --cap-add CHOWN leaves exactly CAP_CHOWN"
else
    fail "capability selection is wrong: $out"
fi

# 9. Explicit opt-outs (these are choices, not failures; prove they take effect).
in_container --seccomp unconfined alpine /bin/sh -c 'grep Seccomp /proc/self/status'
if [[ $rc -eq 0 ]] && grep -q 'Seccomp:[[:space:]]*0' <<<"$out"; then
    pass "--seccomp unconfined disables the filter"
else
    fail "--seccomp unconfined did not take effect: $out"
fi

in_container --allow-new-privs alpine /bin/sh -c 'grep NoNewPrivs /proc/self/status'
if [[ $rc -eq 0 ]] && grep -q 'NoNewPrivs:[[:space:]]*0' <<<"$out"; then
    pass "--allow-new-privs disables no_new_privs when the active policy permits it"
elif [[ $rc -eq 125 ]] && grep -q 'E_POLICY_DENIED' <<<"$out" &&
    grep -q 'require_no_new_privs' <<<"$out"; then
    pass "active policy denies disabling no_new_privs"
else
    fail "--allow-new-privs did not take effect: $out"
fi

# 10. Optional Landlock layer.
in_container --landlock alpine /bin/sh -c 'touch /x'
if [[ $rc -ne 0 ]] && grep -qiE 'permission denied' <<<"$out"; then
    pass "--landlock refuses writes outside the allow-list"
else
    fail "--landlock did not restrict writes (rc=$rc, output: $out)"
fi
in_container --landlock alpine /bin/sh -c 'touch /tmp/ok && echo writable'
if [[ $rc -eq 0 && "$out" == *writable* ]]; then
    pass "--landlock keeps the allow-list writable"
else
    fail "--landlock blocked the allow-list (rc=$rc, output: $out)"
fi

# 11. --privileged must announce itself loudly when policy permits it; otherwise
# the active profile must reject it explicitly.
# Use the default log level: the warning is a normal WARN diagnostic.
out=$(VESSEL_LOG=warn "$bin" run --rm --privileged alpine /bin/sh -c 'grep -E "^(CapEff|NoNewPrivs|Seccomp):" /proc/self/status' 2>&1)
rc=$?
if [[ $rc -eq 0 ]] &&
    grep -qi 'privileged disables container isolation' <<<"$out" &&
    grep -q 'Seccomp:[[:space:]]*0' <<<"$out"; then
    pass "--privileged warns loudly and disables isolation when policy permits it"
elif [[ $rc -eq 125 ]] && grep -q 'E_POLICY_DENIED' <<<"$out" &&
    grep -q 'allow_privileged' <<<"$out"; then
    pass "active policy denies privileged containers"
else
    fail "--privileged warning or behaviour is wrong: $out"
fi

# 12. Namespace identity.
host_time=$(readlink /proc/self/ns/time)
in_container --time-namespace alpine readlink /proc/self/ns/time
if [[ $rc -eq 0 && -n "$out" && "$out" != "$host_time" ]]; then
    pass "--time-namespace creates a private time namespace"
else
    fail "--time-namespace did not take effect (host=$host_time, container=$out)"
fi

for ns in ipc net cgroup; do
    host_ns=$(readlink "/proc/self/ns/$ns")
    in_container alpine readlink "/proc/self/ns/$ns"
    if [[ $rc -eq 0 && -n "$out" && "$out" != "$host_ns" ]]; then
        pass "$ns namespace is private"
    else
        fail "$ns namespace was not unshared (host=$host_ns, container=$out)"
    fi
done

if [[ $failures -ne 0 ]]; then
    echo "security: $failures check(s) failed" >&2
    exit 1
fi
echo "security: all checks passed"
