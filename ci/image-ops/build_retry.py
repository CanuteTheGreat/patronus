#!/usr/bin/env python3
"""Decide from a docker build log whether a failed build is worth repeating.

usage: build_retry.py LOGFILE
  exit 0  transient (network/registry/store error): retry
  exit 1  real build failure (compile error etc): do not retry; the first error is printed
A log with no recognised error line is treated as NOT transient, so an unknown failure is never repeated blindly.
"""
import re
import sys

# a compiler/emerge/cargo failure always wins over a network word that appears earlier in the log
COMPILE = [
    re.compile(r"^(#\d+ [\d.]+\s+)?error(\[E\d+\])?: ", re.M),                 # rustc / cargo
    re.compile(r"could not compile `"),
    re.compile(r"^(#\d+ [\d.]+\s+)?\s*\S+\.(c|cc|cpp|h|rs):\d+(:\d+)?: error", re.M),
    re.compile(r"ninja: build stopped"),
    re.compile(r"^(#\d+ [\d.]+\s+)?make(\[\d+\])?: \*\*\* ", re.M),
    re.compile(r" \* ERROR: \S+ failed \((compile|configure|install|test|prepare|unpack) phase\)"),
    re.compile(r"process \"[^\"]*\" did not complete successfully: exit code: (?!0)\d+"),
]
TRANSIENT = [re.compile(p, re.I) for p in (
    r"failed to solve: .*(unavailable|eof|unexpected eof|connection reset|connection refused|i/o timeout|tls handshake timeout)",
    r"error reading from server: eof",
    r"failed to (copy|fetch|resolve|pull|push)\b.*(eof|timeout|connection|temporary failure|503|502|500|504|429)",
    r"net/http: (request canceled|tls handshake timeout)",
    r"toomanyrequests|too many requests",
    r"temporary failure in name resolution|could not resolve host",
    r"connection reset by peer|connection timed out|read: connection",
    r"received unexpected http status: 5\d\d",
    r"unable to find image .* locally",
    r"no such image|rpc error: code = unavailable",
    r"error pulling image configuration|error from registry",
)]


def first_compile_error(text):
    best = None
    for rx in COMPILE:
        m = rx.search(text)
        if m and (best is None or m.start() < best[0]):
            best = (m.start(), m)
    if best is None:
        return None
    lines = text.splitlines()
    pos = best[0]
    n = text.count("\n", 0, pos)
    return "\n".join(lines[n:n + 12])


def classify(text):
    """-> ('transient', None) | ('compile', first error excerpt) | ('unknown', None)"""
    err = first_compile_error(text)
    if err:
        return "compile", err
    if any(rx.search(text) for rx in TRANSIENT):
        return "transient", None
    return "unknown", None


def main(argv):
    text = open(argv[1], errors="replace").read()
    kind, err = classify(text)
    if kind == "transient":
        return 0
    print("::error::docker build failed with a real (%s) error, not retrying; first error:" % kind)
    print(err or "(no recognised error line; see the build log above)")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
