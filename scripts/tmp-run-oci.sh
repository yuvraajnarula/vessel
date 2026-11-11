#!/usr/bin/env bash
set -uo pipefail
/home/yuvraaj/vessel/scripts/tmp-clean-oci.sh >/dev/null 2>&1
VESSEL_OCI_BIN=/home/yuvraaj/vessel/target/debug/vessel-oci \
VESSEL_TEST_ROOT=/var/lib/vessel-test \
    bash -x /home/yuvraaj/vessel/tests/oci/run.sh >/tmp/oci-test.out 2>&1
status=$?
echo "status=$status"
tail -80 /tmp/oci-test.out
