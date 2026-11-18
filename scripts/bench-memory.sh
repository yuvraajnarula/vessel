#!/usr/bin/env bash
# Phase 12 memory profile (12.9): RSS of `vesseld` and one shim per
# container, under a synthetic load.
#
# Needs root and an Alpine rootfs at $VESSEL_TEST_ROOT/images/alpine/rootfs.
# Build first with `make release`, then run:
#
#   sudo -E env HOME="$HOME" COUNT=100 bash scripts/bench-memory.sh
#
# Set COUNT to change the number of containers. The script starts them,
# samples RSS every second for DURATION seconds, then stops them and
# prints the peak for the daemon and the mean per-shim RSS.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/release/vessel"}
shim=${VESSEL_SHIM_BIN:-"$repo_root/target/release/vessel-shim"}
count=${COUNT:-100}
duration=${DURATION:-30}
image=${IMAGE:-alpine}
payload=${PAYLOAD:-sleep 600}
test_root=${VESSEL_TEST_ROOT:-/var/lib/vessel-test}

if [[ ! -x "$bin" ]]; then
    echo "memory: $bin not found; run 'make release' first" >&2
    exit 1
fi
if [[ $(id -u) -ne 0 ]]; then
    echo "memory: must run as root" >&2
    exit 1
fi
if [[ ! -d "$test_root/images/$image/rootfs" ]]; then
    echo "memory: no rootfs at $test_root/images/$image/rootfs" >&2
    exit 1
fi

export VESSEL_BIN="$bin" VESSEL_SHIM_BIN="$shim" VESSEL_TEST_ROOT="$test_root"
if [[ -d "$HOME/.cargo/bin" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
fi

python3 - <<'PY'
import os, statistics, subprocess, sys, time, json

bin_path = os.environ["VESSEL_BIN"]
count = int(os.environ["COUNT"])
duration = int(os.environ["DURATION"])
image = os.environ["IMAGE"]
payload = os.environ["PAYLOAD"]
test_root = os.environ["VESSEL_TEST_ROOT"]

env = os.environ.copy()
env["VESSEL_ROOT"] = test_root
env.setdefault("VESSEL_LOG", "error")

# Start `count` detached containers so the daemon supervises them.
names = []
for index in range(count):
    name = f"mem{index:04d}"
    result = subprocess.run(
        [bin_path, "run", "-d", "--name", name, image, payload],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr.decode(errors="replace"))
        sys.exit(f"memory: container {index} failed: {result.returncode}")
    names.append(name)

# Sample RSS of the daemon and every shim while the containers run.
def rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except (FileNotFoundError, ProcessLookupError, ValueError):
        pass
    return 0

def pids_of(pattern):
    out = subprocess.run(["pgrep", "-x", pattern], capture_output=True, text=True)
    return [int(line) for line in out.stdout.split() if line.strip()]

daemon_samples = []
shim_samples = []
start = time.time()
while time.time() - start < duration:
    for pid in pids_of("vesseld"):
        daemon_samples.append(rss_kb(pid))
    for pid in pids_of("vessel-shim"):
        shim_samples.append(rss_kb(pid))
    time.sleep(1)

# Tear everything down.
for name in names:
    subprocess.run([bin_path, "rm", "-f", name], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, env=env)

daemon_peak = max(daemon_samples) if daemon_samples else 0
daemon_mean = statistics.mean(daemon_samples) if daemon_samples else 0
shim_peak = max(shim_samples) if shim_samples else 0
shim_mean = statistics.mean(shim_samples) if shim_samples else 0
shim_per_container = (shim_mean / count) if count else 0

print(f"date: {time.strftime('%Y-%m-%d')}")
print(f"containers: {count}")
print(f"duration: {duration}s")
print(f"daemon samples: {len(daemon_samples)}")
print(f"shim samples: {len(shim_samples)}")
print()
print("| Metric | Value |")
print("|---|---|")
print(f"| Daemon peak RSS | {daemon_peak / 1024:.2f} MiB |")
print(f"| Daemon mean RSS | {daemon_mean / 1024:.2f} MiB |")
print(f"| Shim peak RSS | {shim_peak / 1024:.2f} MiB |")
print(f"| Shim mean RSS | {shim_mean / 1024:.2f} MiB |")
print(f"| Per-container shim RSS | {shim_per_container / 1024:.2f} MiB |")
print(f"| Projected daemon RSS at 1000 containers | {daemon_mean + 1000 * shim_per_container:.2f} MiB |")
PY