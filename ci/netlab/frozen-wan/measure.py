"""Check host tap timestamps against a conservative pre-cont timestamp."""
from decimal import Decimal
import sys


def measure(resume, down, frames):
    if not (0 <= down - resume < 1):
        raise ValueError("WAN shutdown outside resume budget")
    if not frames or min(frames) >= resume:
        raise ValueError("missing pre-pause positive control")
    stale = [t - resume for t in frames if t >= resume]
    first, last = (min(stale), max(stale)) if stale else (0, 0)
    span = last - first
    print(f"frames={len(stale)} first_ms={first*1000} last_ms={last*1000} "
          f"span_ms={span*1000} down_ms={(down-resume)*1000}")
    if last >= 1:
        raise ValueError("late former-owner frame")
    return len(stale), span


if __name__ == "__main__":
    with open(sys.argv[3], encoding="ascii") as capture:
        measure(Decimal(sys.argv[1]), Decimal(sys.argv[2]),
                [Decimal(line.split()[0]) for line in capture if line.strip()])
