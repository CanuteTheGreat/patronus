#!/usr/bin/env python3
"""Print the slowest build units of the last `cargo --timings` run (target/cargo-timings/cargo-timing.html)."""
import glob, json, re, sys
files = sorted(glob.glob("target/cargo-timings/cargo-timing*.html"))
if not files:
    sys.exit("no cargo timings found")
html = open(files[-1]).read()
m = re.search(r"const UNIT_DATA = (\[.*?\]);\n", html, re.S)
units = json.loads(m.group(1))
units.sort(key=lambda u: -u["duration"])
for u in units[:14]:
    print("UNIT-TIME %6.0f s  %s %s%s" % (u["duration"], u["name"], u["version"], " (" + u["mode"] + ")" if u.get("mode") else ""))
