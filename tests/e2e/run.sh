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

if [[ $failures -ne 0 ]]; then
    echo "e2e: $failures check(s) failed" >&2
    exit 1
fi
echo "e2e: all checks passed"
