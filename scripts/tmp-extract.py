#!/usr/bin/env python3
import re

path = "/tmp/rt-linux_rootfs_propagation.out"
data = open(path, "r", errors="replace").read()
index = data.find("not ok 1")
print("first failure at", index)
print(data[max(0, index - 200): index + 2500])
print("=== stderr occurrences ===")
for match in list(re.finditer(r'"stderr"', data))[:5]:
    print(data[max(0, match.start() - 600): match.start() + 1200])
    print("---")
