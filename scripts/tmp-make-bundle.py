#!/usr/bin/env python3
"""Builds a minimal OCI bundle for manual vessel-oci tests."""
import json
import os
import sys

bundle = sys.argv[1]
rootfs = sys.argv[2]
command = sys.argv[3:]
os.makedirs(bundle, exist_ok=True)
if not os.path.lexists(os.path.join(bundle, "rootfs")):
    os.symlink(rootfs, os.path.join(bundle, "rootfs"))

caps = [
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER",
    "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID",
    "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE",
    "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE",
]
config = {
    "ociVersion": "1.0.2",
    "process": {
        "terminal": False,
        "user": {"uid": 0, "gid": 0},
        "args": command,
        "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
        "cwd": "/",
        "capabilities": {
            "bounding": caps,
            "effective": caps,
            "permitted": caps,
            "inheritable": [],
            "ambient": [],
        },
        "rlimits": [{"type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024}],
        "noNewPrivileges": False,
    },
    "root": {"path": "rootfs", "readonly": False},
    "hostname": "vessel-oci-test",
    "mounts": [
        {"destination": "/proc", "type": "proc", "source": "proc",
         "options": ["nosuid", "noexec", "nodev"]},
        {"destination": "/dev", "type": "tmpfs", "source": "tmpfs",
         "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
        {"destination": "/dev/pts", "type": "devpts", "source": "devpts",
         "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]},
        {"destination": "/dev/shm", "type": "tmpfs", "source": "shm",
         "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]},
        {"destination": "/dev/mqueue", "type": "mqueue", "source": "mqueue",
         "options": ["nosuid", "noexec", "nodev"]},
        {"destination": "/sys", "type": "sysfs", "source": "sysfs",
         "options": ["nosuid", "noexec", "nodev", "ro"]},
        {"destination": "/sys/fs/cgroup", "type": "cgroup2", "source": "cgroup2",
         "options": ["nosuid", "noexec", "nodev", "relatime", "ro"]},
    ],
    "linux": {
        "resources": {"devices": [{"allow": False, "access": "rwm"}]},
        "namespaces": [
            {"type": "pid"}, {"type": "network"}, {"type": "ipc"},
            {"type": "uts"}, {"type": "mount"}, {"type": "cgroup"},
        ],
        "maskedPaths": [
            "/proc/kcore", "/proc/keys", "/proc/timer_list",
            "/proc/sched_debug", "/proc/scsi", "/sys/firmware",
        ],
        "readonlyPaths": [
            "/proc/asound", "/proc/bus", "/proc/fs", "/proc/irq",
            "/proc/sys", "/proc/sysrq-trigger",
        ],
        "devices": [
            {"path": "/dev/null", "type": "c", "major": 1, "minor": 3,
             "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/zero", "type": "c", "major": 1, "minor": 5,
             "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/full", "type": "c", "major": 1, "minor": 7,
             "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/random", "type": "c", "major": 1, "minor": 8,
             "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/urandom", "type": "c", "major": 1, "minor": 9,
             "fileMode": 438, "uid": 0, "gid": 0},
            {"path": "/dev/tty", "type": "c", "major": 5, "minor": 0,
             "fileMode": 438, "uid": 0, "gid": 0},
        ],
    },
}
if os.environ.get("WITH_HOOKS") == "1":
    output = os.path.join(bundle, "output")
    sh = os.path.join(bundle, "rootfs", "bin", "sh")
    def hook(script):
        return {
            "path": sh,
            "args": ["sh", "-c", script],
        }
    config["hooks"] = {
        "prestart": [hook("echo pre-start1 called >> %s" % output)],
        "poststart": [hook("echo post-start1 called >> %s" % output)],
        "poststop": [hook("echo post-stop1 called >> %s" % output)],
    }

if os.environ.get("WITH_SECCOMP") == "1":
    with open("/home/yuvraaj/vessel/crates/vessel-runtime/resources/seccomp/default.json") as f:
        profile = json.load(f)
    profile.pop("comment", None)
    for entry in profile.get("syscalls", []):
        entry.pop("comment", None)
    config["linux"]["seccomp"] = profile
    config["process"]["noNewPrivileges"] = True
    config["process"]["seccomp"] = None

with open(os.path.join(bundle, "config.json"), "w") as f:
    json.dump(config, f, indent=2)
