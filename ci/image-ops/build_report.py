#!/usr/bin/env python3
"""Say where the time of a `docker build` (BuildKit plain progress) went, and what Portage compiled that the base image should hold.

usage: build_report.py LOGFILE
Prints the layers that took 20 s or more (or were cached), and every package merged besides net-firewall/patronus itself and sys-libs/libcap (its own step): with a
current CI base image that list is empty. Never fails the job (exit 0); a package list is a ::warning::.
"""
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")
STEP = re.compile(r"^#(\d+) \[(?:\S+\s+)?(\d+/\d+)\] (.*)$")
DONE = re.compile(r"^#(\d+) DONE ([\d.]+)s")
CACHED = re.compile(r"^#(\d+) CACHED")
EMERGE = re.compile(r"^#(\d+) [\d.]+\s+>>> Emerging \((\d+) of (\d+)\) (\S+)")


def parse(text):
    names, secs, cached, merged = {}, {}, set(), {}
    for line in ANSI.sub("", text).splitlines():
        m = STEP.match(line)
        if m and m.group(1) not in names:
            names[m.group(1)] = "[%s] %s" % (m.group(2), m.group(3)[:90])
        m = DONE.match(line)
        if m:
            secs[m.group(1)] = float(m.group(2))
        m = CACHED.match(line)
        if m:
            cached.add(m.group(1))
        m = EMERGE.match(line)
        if m and "net-firewall/patronus-" not in m.group(4) and not m.group(4).startswith("sys-libs/libcap-"):
            merged.setdefault(m.group(1), []).append(m.group(4))
    return names, secs, cached, merged


def report(text):
    names, secs, cached, merged = parse(text)
    out = ["build layers (>= 20 s, or cached):"]
    for i in sorted(names, key=int):
        if i in cached:
            out.append("  CACHED        %s" % names[i])
        elif secs.get(i, 0) >= 20:
            out.append("  %7.0f s     %s" % (secs[i], names[i]))
    layer_total = sum(v for k, v in secs.items() if k in names)
    out.append("  sum of layer times %.0f s (layers overlap when BuildKit runs them side by side)" % layer_total)
    for i, pk in sorted(merged.items(), key=lambda kv: int(kv[0])):
        out.append("::warning::%s compiled %d package(s) the CI base image should hold: %s" % (names.get(i, "#" + i), len(pk), " ".join(pk)))
    return "\n".join(out)


if __name__ == "__main__":
    try:
        print(report(open(sys.argv[1], errors="replace").read()))
    except Exception as e:  # a report must never fail a build
        print("build_report: %s" % e)
