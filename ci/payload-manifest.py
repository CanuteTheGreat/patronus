#!/usr/bin/env python3
"""Merge DIST lines into net-firewall/patronus/Manifest (used by ci/payload-publish.sh).

usage: payload-manifest.py <new-dist-lines-file> <keep-stamp>...   (old Manifest on stdin, merged Manifest on stdout)
Only lines of the kept 12-digit stamps survive, one line per distfile name (the new line wins)."""
import re
import sys

new_file, keep = sys.argv[1], set(sys.argv[2:])
seen = {}
for line in list(sys.stdin) + open(new_file).read().splitlines():
    line = line.rstrip("\n")
    if not line.startswith("DIST "):
        continue
    m = re.search(r"_p(\d{12})-", line)
    if m and m.group(1) in keep:
        seen[line.split()[1]] = line
for name in sorted(seen):
    print(seen[name])
