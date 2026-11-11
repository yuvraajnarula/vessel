#!/usr/bin/env bash
set -u
BIN=/home/yuvraaj/vessel/target/debug/vessel
export VESSEL_ROOT=/var/lib/vessel-test
$BIN run --rm alpine /bin/sh -c 'unshare -U true; echo unshare-rc=$?; grep Seccomp /proc/self/status'
