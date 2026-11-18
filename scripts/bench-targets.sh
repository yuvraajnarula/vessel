#!/usr/bin/env bash
# Phase 12 explicit targets (12.2): the metrics that must improve after
# each phase-12 item lands. Run as root with `make bench`.
#
#   sudo -E env HOME="$HOME" RUNS=100 bash scripts/bench-baseline.sh
#
# Each target is a wall-clock or size threshold. A run that misses one is a
# regression to investigate, not necessarily a failure: the host, page cache
# and toolchain move between runs.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bin=${VESSEL_BIN:-"$repo_root/target/release/vessel"}
shim=${VESSEL_SHIM_BIN:-"$repo_root/target/release/vessel-shim"}
runs=${RUNS:-100}
image=${IMAGE:-alpine}
payload=${PAYLOAD:-/bin/true}
test_root=${VESSEL_TEST_ROOT:-/var/lib/vessel-test}

if [[ ! -x "$bin" ]]; then
    echo "targets: $bin not found; run 'make release' first" >&2
    exit 1
fi
if [[ $(id -u) -ne 0 ]]; then
    echo "targets: must run as root" >&2
    exit 1
fi
if [[ ! -d "$test_root/images/$image/rootfs" ]]; then
    echo "targets: no rootfs at $test_root/images/$image/rootfs" >&2
    exit 1
fi

export VESSEL_BIN="$bin" RUNS="$runs" IMAGE="$image" PAYLOAD="$payload" VESSEL_TEST_ROOT="$test_root"
if [[ -d "$HOME/.cargo/bin" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
fi

python3 - <<'PY'
import os, statistics, subprocess, sys, time

bin_path = os.environ["VESSEL_BIN"]
runs = int(os.environ["RUNS"])
image = os.environ["IMAGE"]
payload = os.environ["PAYLOAD"]
command = [bin_path, "run", image, payload]
env = os.environ.copy()
env.setdefault("VESSEL_LOG", "error")
env["VESSEL_ROOT"] = os.environ["VESSEL_TEST_ROOT"]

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
        sys.exit(f"targets: run {index + 1} exited {result.returncode}")
    samples.append(elapsed_ms)

samples.sort()
n = len(samples)
median = statistics.median(samples)
p95 = samples[min(n - 1, int(0.95 * n))]
binary_bytes = os.path.getsize(bin_path)
shim_bytes = os.path.getsize(os.environ.get("VESSEL_SHIM_BIN", bin_path))

# Phase 12 targets. A run that misses one is a regression to investigate.
TARGETS = [
    ("median_ms",  median,  25.0,  "vessel run median under 25 ms"),
    ("p95_ms",     p95,     60.0,  "vessel run p95 under 60 ms"),
    ("binary_bytes", binary_bytes, 3_500_000, "release binary under 3.5 MiB"),
    ("shim_bytes", shim_bytes, 3_500_000, "shim binary under 3.5 MiB"),
]

print(f"date: {time.strftime('%Y-%m-%d')}")
print(f"runs: {n} (after 3 warmups)")
print(f"command: vessel run {image} {payload}")
print()
print("| Metric | Value | Target | Status |")
print("|---|---|---|---|")
all_pass = True
for name, value, target, description in TARGETS:
    passed = value <= target
    all_pass &= passed
    status = "ok" if passed else "MISS"
    print(f"| {name} | {value:.2f} | {target:.0f} | {status} |")

if not all_pass:
    print("\nOne or more phase 12 targets were missed; see scripts/bench-targets.sh.")
    sys.exit(1)
print("\nAll phase 12 targets met.")
PY