#!/usr/bin/env python3
"""mklayer.py OLD NEW OUT: OUT = a sparse file holding the 4 KiB blocks in which NEW differs from OLD (a layer: OLD + OUT reads as NEW)."""
import os, sys
old, new, out = sys.argv[1:4]
BS, CH = 4096, 1 << 20
fo, fn = os.open(old, os.O_RDONLY), os.open(new, os.O_RDONLY)
size = os.fstat(fn).st_size
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
os.ftruncate(fd, size)
n = 0
for off in range(0, size, CH):
    a, b = os.pread(fo, CH, off), os.pread(fn, CH, off)
    if a == b:
        continue
    for i in range(0, len(b), BS):
        if a[i:i + BS] != b[i:i + BS]:
            os.pwrite(fd, b[i:i + BS], off + i); n += 1     # written even when all zero: a hole would read the older layer's data
os.close(fd)
print("blocks changed:", n, "=", n * BS // 1048576, "MiB")
