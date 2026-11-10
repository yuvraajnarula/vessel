#!/usr/bin/env bash
# Measure the phase 0 baseline: create/run/delete of a trivial container.
#
# Needs root and an Alpine rootfs at $HOME/.vessel/images/alpine/rootfs
# (pre-phase 4 layout). Build first with `make release`, then run:
#
#   sudo -E env HOME="$HOME" RUNS=100 bash scripts/bench-baseline.sh
#
# Set VESSEL_BIN to benchmark another binary.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/release/vessel"}
runs=${RUNS:-100}
image=${IMAGE:-alpine}
payload=${PAYLOAD:-/bin/true}

if [[ ! -x "$bin" ]]; then
    echo "baseline: $bin not found; run 'make release' first" >&2
    exit 1
fi
if [[ $(id -u) -ne 0 ]]; then
    echo "baseline: must run as root (container setup needs namespaces)" >&2
    exit 1
fi
if [[ ! -d "$HOME/.vessel/images/$image/rootfs" ]]; then
    echo "baseline: no rootfs at $HOME/.vessel/images/$image/rootfs" >&2
    echo "baseline: set HOME to the account that owns the extracted image" >&2
    exit 1
fi

export VESSEL_BIN="$bin" RUNS="$runs" IMAGE="$image" PAYLOAD="$payload"
if [[ -d "$HOME/.cargo/bin" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
fi
python3 - <<'PY'
import math
import os
import statistics
import subprocess
import sys
import time

bin_path = os.environ["VESSEL_BIN"]
runs = int(os.environ["RUNS"])
image = os.environ["IMAGE"]
payload = os.environ["PAYLOAD"]
command = [bin_path, "run", image, payload]

env = os.environ.copy()
env.setdefault("VESSEL_LOG", "error")

# Warm the page cache and any lazy initialization.
for _ in range(3):
    subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   env=env, check=True)

samples = []
for index in range(runs):
    start = time.perf_counter_ns()
    result = subprocess.run(command, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, env=env)
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
    if result.returncode != 0:
        sys.stderr.write(result.stderr.decode(errors="replace"))
        sys.exit(f"baseline: run {index + 1} exited {result.returncode}")
    samples.append(elapsed_ms)

samples.sort()
n = len(samples)
p95 = samples[min(n - 1, math.ceil(0.95 * n) - 1)]
binary_bytes = os.path.getsize(bin_path)
kernel = os.uname().release
rustc = subprocess.run(["rustc", "--version"], capture_output=True, text=True,
                       check=True).stdout.strip()

print(f"date: {time.strftime('%Y-%m-%d')}")
print(f"kernel: {kernel}")
print(f"rustc: {rustc}")
print(f"runs: {n} (after 3 warmups)")
print(f"command: vessel run {image} {payload}")
print(f"median_ms: {statistics.median(samples):.2f}")
print(f"mean_ms: {statistics.fmean(samples):.2f}")
print(f"p95_ms: {p95:.2f}")
print(f"min_ms: {samples[0]:.2f}")
print(f"max_ms: {samples[-1]:.2f}")
print(f"binary_bytes: {binary_bytes}")
print()
print("| Metric | Value |")
print("|---|---|")
print(f"| Median | {statistics.median(samples):.2f} ms |")
print(f"| p95 | {p95:.2f} ms |")
print(f"| Min / max | {samples[0]:.2f} / {samples[-1]:.2f} ms |")
print(f"| Release binary | {binary_bytes} bytes |")
PY
