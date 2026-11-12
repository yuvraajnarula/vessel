#!/usr/bin/env bash
# Root-only OCI runtime integration checks for `vessel-oci`.
#
# Run through `make test-root` (or as root with VESSEL_TEST_ROOT pointing at an
# isolated test directory). These checks never touch /var/lib/vessel or the
# developer's running containers; every state directory lives under a mktemp
# root and every bundle uses a private copy of the test image.

set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
    echo "tests/oci/run.sh must run as root" >&2
    exit 1
fi

repo=$(cd "$(dirname "$0")/../.." && pwd)
bin=${VESSEL_OCI_BIN:-$repo/target/debug/vessel-oci}
test_root=${VESSEL_TEST_ROOT:-/var/lib/vessel-test}
rootfs=$test_root/images/alpine/rootfs

if [[ ! -x $bin ]]; then
    echo "missing vessel-oci binary at $bin (run make build)" >&2
    exit 1
fi
if [[ ! -d $rootfs ]]; then
    echo "missing test image at $rootfs" >&2
    exit 1
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/vessel-oci-test.XXXXXX")
oci_root=$(mktemp -d "${TMPDIR:-/tmp}/vessel-oci-state.XXXXXX")
cgroup_before=$(find /sys/fs/cgroup/vessel -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort || true)
bundle=
id=

cleanup() {
    if [[ -n ${id:-} && -d $oci_root/$id ]]; then
        "$bin" --root "$oci_root" delete --force "$id" >/dev/null 2>&1 || true
    fi
    for state_dir in "$oci_root"/*; do
        [[ -d $state_dir ]] || continue
        "$bin" --root "$oci_root" delete --force "$(basename "$state_dir")" >/dev/null 2>&1 || true
    done
    rm -rf "$work" "$oci_root"
}
trap cleanup EXIT

fail() {
    echo "not ok - $*" >&2
    exit 1
}

ok() {
    echo "ok - $*"
}

assert_file() {
    local path=$1 expected=$2
    [[ -f $path ]] || fail "missing $path"
    [[ $(cat "$path") == "$expected" ]] || fail "$path: expected '$expected', got '$(cat "$path")'"
}

assert_state() {
    local want=$1 state_json
    state_json=$("$bin" --root "$oci_root" state "$id") || fail "state failed for $id"
    grep -Eq "\"status\"[[:space:]]*:[[:space:]]*\"$want\"" <<<"$state_json" ||
        fail "state for $id: expected '$want', got $state_json"
}

assert_no_cgroup_leak() {
    local after
    after=$(find /sys/fs/cgroup/vessel -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort || true)
    [[ $after == "$cgroup_before" ]] || fail "leaked cgroup(s): ${after//$'\n'/ }"
}

new_bundle() {
    local name=$1
    bundle=$work/$name
    mkdir -p "$bundle/out"
    cp -a "$rootfs" "$bundle/rootfs"
    chmod 0777 "$bundle/out"
}

write_script() {
    cat >"$bundle/out/test.sh"
    chmod 0755 "$bundle/out/test.sh"
}

DEFAULT_CAPS='{"bounding":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE"],"effective":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE"],"inheritable":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE"],"permitted":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE"],"ambient":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE"]}'
CHOWN_CAP='{"bounding":["CAP_CHOWN"],"effective":["CAP_CHOWN"],"inheritable":["CAP_CHOWN"],"permitted":["CAP_CHOWN"],"ambient":["CAP_CHOWN"]}'
SYSADMIN_CAPS='{"bounding":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE","CAP_SYS_ADMIN"],"effective":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE","CAP_SYS_ADMIN"],"inheritable":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE","CAP_SYS_ADMIN"],"permitted":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE","CAP_SYS_ADMIN"],"ambient":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE","CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE","CAP_SYS_ADMIN"]}'
SECCOMP='{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["unshare","setns"],"action":"SCMP_ACT_ERRNO","errnoRet":1}]}'

write_config() {
    local readonly=$1 uid=$2 gid=$3 caps=$4 seccomp=$5 hooks=$6
    local rlimit_soft=${7:-1024} rlimit_hard=${8:-1024}
    cat >"$bundle/config.json" <<EOF
{
  "ociVersion": "1.3.0",
  "root": {"path": "rootfs", "readonly": $readonly},
  "process": {
    "terminal": false,
    "user": {"uid": $uid, "gid": $gid},
    "args": ["/bin/sh", "/out/test.sh"],
    "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"],
    "cwd": "/",
    "noNewPrivileges": true,
    "capabilities": $caps,
    "rlimits": [{"type": "RLIMIT_NOFILE", "hard": $rlimit_hard, "soft": $rlimit_soft}]
  },
  "hostname": "vessel-oci-test",
  "mounts": [
    {"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"]},
    {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
    {"destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"]},
    {"destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]},
    {"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"]},
    {"destination": "/out", "type": "bind", "source": "$bundle/out", "options": ["rbind", "rw"]}
  ],
  "linux": {
    "namespaces": [
      {"type": "pid"},
      {"type": "mount"},
      {"type": "ipc"},
      {"type": "uts"},
      {"type": "network"},
      {"type": "cgroup"}
    ],
    "maskedPaths": ["/proc/kcore", "/proc/keys", "/proc/timer_list", "/proc/sched_debug", "/proc/scsi", "/sys/firmware"],
    "readonlyPaths": ["/proc/asound", "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"],
    "seccomp": $seccomp
  },
  "hooks": $hooks
}
EOF
}

create_container() {
    "$bin" --root "$oci_root" create --bundle "$bundle" "$id" \
        >"$bundle/create.out" 2>"$bundle/create.err" ||
        fail "create failed for $id: $(cat "$bundle/create.err")"
    assert_state created
}

start_container() {
    "$bin" --root "$oci_root" start "$id" >"$bundle/start.out" 2>"$bundle/start.err" ||
        fail "start failed for $id: $(cat "$bundle/start.err")"
}

wait_stopped() {
    local attempt state_json
    for attempt in $(seq 1 200); do
        state_json=$("$bin" --root "$oci_root" state "$id" 2>/dev/null || true)
        if grep -Eq '"status"[[:space:]]*:[[:space:]]*"stopped"' <<<"$state_json"; then
            return 0
        fi
        sleep 0.05
    done
    fail "container $id did not stop"
}

delete_container() {
    "$bin" --root "$oci_root" delete "$id" >"$bundle/delete.out" 2>"$bundle/delete.err" ||
        fail "delete failed for $id: $(cat "$bundle/delete.err")"
    [[ ! -d $oci_root/$id ]] || fail "state directory for $id still exists"
}

finish_test() {
    local name=$1
    delete_container
    assert_no_cgroup_leak
    ok "$name"
}

# 1. Basic lifecycle, default devices/symlinks, capability mask and pid-file.
new_bundle basic
id=basic-$$
write_script <<'SH'
#!/bin/sh
echo hello > /out/stdout
grep '^CapEff:' /proc/self/status | awk '{print $2}' > /out/capeff
ls /dev/null /dev/zero /dev/full /dev/random /dev/urandom /dev/tty /dev/ptmx /dev/fd /dev/stdin /dev/stdout /dev/stderr > /out/devices
SH
write_config false 0 0 "$DEFAULT_CAPS" null null
pid_file=$bundle/pid
"$bin" --root "$oci_root" create --bundle "$bundle" --pid-file "$pid_file" "$id" \
    >"$bundle/create.out" 2>"$bundle/create.err" ||
    fail "create with pid-file failed: $(cat "$bundle/create.err")"
[[ -s $pid_file ]] || fail "pid-file was not written"
pid=$(cat "$pid_file")
[[ $pid =~ ^[0-9]+$ ]] || fail "pid-file does not contain a bare integer: '$pid'"
assert_state created
grep -Eq "\"pid\"[[:space:]]*:[[:space:]]*$pid" <<<"$("$bin" --root "$oci_root" state "$id")" ||
    fail "state PID does not match pid-file"
start_container
wait_stopped
assert_file "$bundle/out/stdout" hello
assert_file "$bundle/out/capeff" 00000000a80425fb
[[ -s $bundle/out/devices ]] || fail "default devices are missing"
finish_test "basic lifecycle, devices, capabilities and pid-file"

# 2. Read-only rootfs keeps /out writable but rejects writes to /.
new_bundle readonly
id=readonly-$$
write_script <<'SH'
#!/bin/sh
if echo nope > /x 2>/dev/null; then
    echo 0 > /out/ro_status
else
    echo $? > /out/ro_status
fi
echo writable > /out/writable
SH
write_config true 0 0 "$DEFAULT_CAPS" null null
create_container
start_container
wait_stopped
[[ $(cat "$bundle/out/ro_status") -ne 0 ]] || fail "write to read-only rootfs succeeded"
assert_file "$bundle/out/writable" writable
[[ ! -e $bundle/rootfs/x ]] || fail "read-only rootfs was modified"
finish_test "read-only rootfs"

# 3. Process user switch.
new_bundle user
id=user-$$
write_script <<'SH'
#!/bin/sh
id -u > /out/uid
id -g > /out/gid
echo ok > /out/user-writable
SH
write_config false 1000 1000 "$DEFAULT_CAPS" null null
create_container
start_container
wait_stopped
assert_file "$bundle/out/uid" 1000
assert_file "$bundle/out/gid" 1000
assert_file "$bundle/out/user-writable" ok
finish_test "process user switch"

# 4. Capability sets are enforced.
new_bundle caps
id=caps-$$
write_script <<'SH'
#!/bin/sh
grep '^CapEff:' /proc/self/status | awk '{print $2}' > /out/capeff
SH
write_config false 0 0 "$CHOWN_CAP" null null
create_container
start_container
wait_stopped
assert_file "$bundle/out/capeff" 0000000000000001
finish_test "capability sets"

# 5. Seccomp denies unshare even when CAP_SYS_ADMIN is granted.
new_bundle seccomp
id=seccomp-$$
write_script <<'SH'
#!/bin/sh
if unshare -m true 2>/dev/null; then
    echo 0 > /out/unshare
else
    echo $? > /out/unshare
fi
echo alive > /out/alive
grep '^Seccomp:' /proc/self/status | awk '{print $2}' > /out/seccomp
SH
write_config false 0 0 "$SYSADMIN_CAPS" "$SECCOMP" null
create_container
start_container
wait_stopped
[[ $(cat "$bundle/out/unshare") -ne 0 ]] || fail "seccomp did not deny unshare"
assert_file "$bundle/out/alive" alive
assert_file "$bundle/out/seccomp" 2
finish_test "seccomp"

# 6. Lifecycle hooks, their order and their state documents.
new_bundle hooks
id=hooks-$$
write_script <<'SH'
#!/bin/sh
sleep 1
echo process >> /out/hooks.log
SH
hooks=$(cat <<EOF
{
  "createRuntime": [{"path": "/bin/sh", "args": ["sh", "-c", "/bin/cat > '$bundle/out/createRuntime.json'; echo createRuntime >> '$bundle/out/hooks.log'"]}],
  "createContainer": [{"path": "/bin/sh", "args": ["sh", "-c", "/bin/cat > '$bundle/out/createContainer.json'; echo createContainer >> '$bundle/out/hooks.log'"]}],
  "startContainer": [{"path": "/bin/sh", "args": ["sh", "-c", "/bin/cat > '/out/startContainer.json'; echo startContainer >> '/out/hooks.log'"]}],
  "poststart": [{"path": "/bin/sh", "args": ["sh", "-c", "/bin/cat > '$bundle/out/poststart.json'; echo poststart >> '$bundle/out/hooks.log'"]}],
  "poststop": [{"path": "/bin/sh", "args": ["sh", "-c", "/bin/cat > '$bundle/out/poststop.json'; echo poststop >> '$bundle/out/hooks.log'"]}]
}
EOF
)
write_config false 0 0 "$DEFAULT_CAPS" null "$hooks"
create_container
grep -q '^createRuntime$' "$bundle/out/hooks.log" || fail "createRuntime hook missing after create"
grep -q '^createContainer$' "$bundle/out/hooks.log" || fail "createContainer hook missing after create"
grep -q '^startContainer$' "$bundle/out/hooks.log" && fail "startContainer ran during create"
start_container
wait_stopped
# poststart may race with the payload's startContainer hook, so only assert
# the order that the runtime itself controls.
runtime_line=$(grep -n '^createRuntime$' "$bundle/out/hooks.log" | cut -d: -f1)
container_line=$(grep -n '^createContainer$' "$bundle/out/hooks.log" | cut -d: -f1)
start_line=$(grep -n '^startContainer$' "$bundle/out/hooks.log" | cut -d: -f1)
poststart_line=$(grep -n '^poststart$' "$bundle/out/hooks.log" | cut -d: -f1)
[[ -n $runtime_line && -n $container_line && -n $start_line && -n $poststart_line ]] ||
    fail "one or more hooks did not run"
(( runtime_line < container_line && container_line < start_line )) ||
    fail "unexpected hook order: createRuntime=$runtime_line createContainer=$container_line startContainer=$start_line"
for name in createRuntime createContainer startContainer; do
    grep -q '"status":"created"' "$bundle/out/$name.json" || fail "$name state is not 'created'"
done
grep -q '"status":"running"' "$bundle/out/poststart.json" || fail "poststart state is not 'running'"
delete_container
grep -q '^poststop$' "$bundle/out/hooks.log" || fail "poststop hook missing after delete"
grep -q '"status":"stopped"' "$bundle/out/poststop.json" || fail "poststop state is not 'stopped'"
assert_no_cgroup_leak
ok "lifecycle hooks"

# 7. POSIX rlimits keep distinct soft and hard values.
new_bundle rlimits
id=rlimits-$$
write_script <<'SH'
#!/bin/sh
ulimit -Sn > /out/soft
ulimit -Hn > /out/hard
SH
write_config false 0 0 "$DEFAULT_CAPS" null null 3000 4000
create_container
start_container
wait_stopped
assert_file "$bundle/out/soft" 3000
assert_file "$bundle/out/hard" 4000
finish_test "rlimits"

# 8. kill terminates a running container, state becomes stopped.
new_bundle kill
id=kill-$$
write_script <<'SH'
#!/bin/sh
sleep 30
SH
write_config false 0 0 "$DEFAULT_CAPS" null null
create_container
start_container
assert_state running
"$bin" --root "$oci_root" kill "$id" KILL >"$bundle/kill.out" 2>"$bundle/kill.err" ||
    fail "kill failed: $(cat "$bundle/kill.err")"
wait_stopped
finish_test "kill"

# 9. Features output advertises the implemented surface.
features=$("$bin" features)
grep -q '"ociVersionMax": "1.3.0"' <<<"$features" || fail "features lacks ociVersionMax"
grep -q '"v2": true' <<<"$features" || fail "features lacks cgroup v2"
grep -q '"enabled": true' <<<"$features" || fail "features lacks seccomp"
grep -q '"unbindable"' <<<"$features" || fail "features lacks unbindable propagation"
ok "features"

echo "All OCI runtime checks passed."
