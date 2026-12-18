#!/bin/sh
# Patronus: fix a LAN port stuck on a 169.254.x.x address (no DHCP for LAN clients).
#
#   curl -fsSL https://patronus.errant.solutions/fix/lan-dhcp.sh | sudo sh
#
# Optional settings (environment):
#   LAN=enp2s0                 LAN port (default: lan_interface from /etc/patronus/patronus.toml)
#   LAN_ADDRESS=192.168.1.1/24 router address on the LAN (default 192.168.1.1/24, or 192.168.2.1/24
#                              if the WAN is already in 192.168.1.0/24)
#   DRY_RUN=1                  show what would change, change nothing
#
# What it does:
#   1. Records the LAN address and a DHCP pool (.100-.249) in /etc/patronus/patronus.toml [firstboot],
#      so Patronus itself owns the LAN port (the same path a fresh install takes).
#   2. Stops the system DHCP client from touching the LAN port: global `noipv4ll` and
#      `denyinterfaces <LAN>` at the top of /etc/dhcpcd.conf (dhcpcd ignores them further down),
#      and removes any `interface <LAN>` block.
#   3. Releases the 169.254 address, restarts dhcpcd and runs `patronus apply`.
# Every file it changes is backed up next to the original as *.bak-lan-dhcp-<time>.
# A later Patronus update (the "dhcp-lan" fix) does this on its own; the edits stay valid after it.
set -eu

TOML=/etc/patronus/patronus.toml
DHCPCD=/etc/dhcpcd.conf
STAMP=$(date +%Y%m%d-%H%M%S)
DRY=${DRY_RUN:-0}

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
run() { if [ "$DRY" = 1 ]; then say "  (dry run) $*"; else "$@"; fi; }

[ "$(id -u)" = 0 ] || die "run as root (sudo sh)"
command -v patronus >/dev/null 2>&1 || die "patronus is not installed on this machine"
command -v python3 >/dev/null 2>&1 || die "python3 not found"
[ -f "$TOML" ] || die "$TOML not found"

ROLES=$(python3 - "$TOML" <<'PY'
import sys, tomllib
d = tomllib.load(open(sys.argv[1], "rb")).get("network", {})
def first(k):
    v = d.get(k + "s") or d.get(k) or ""
    return v[0] if isinstance(v, list) and v else (v if isinstance(v, str) else "")
print(first("wan_interface"), first("lan_interface"))
PY
)
WAN=${ROLES%% *}; TOML_LAN=${ROLES#* }
LAN=${LAN:-$TOML_LAN}
[ -n "$LAN" ] || LAN=enp2s0
[ -e "/sys/class/net/$LAN" ] || die "LAN port '$LAN' does not exist (ip -br link shows the ports; rerun with LAN=<name>)"
[ "$LAN" != "$WAN" ] || die "LAN and WAN are the same port ($LAN)"
# Never take over an uplink: a LAN port holding a DHCP lease (other than 169.254) is plugged into another router/modem.
UP=$(ip -4 -o addr show dev "$LAN" | grep ' dynamic' | awk '{print $4}' | grep -v '^169\.254\.' | head -1 || true)
if [ -n "$UP" ] && [ "${FORCE:-0}" != 1 ]; then
  die "LAN port $LAN has $UP from a DHCP server, so it is plugged into a modem/router, not your LAN.
Check which port each cable is in (ip -br -4 addr), then swap the cables or rerun with LAN=<the PC side port>."
fi

if [ -z "${LAN_ADDRESS:-}" ]; then
  LAN_ADDRESS=192.168.1.1/24
  if [ -n "$WAN" ] && ip -4 -o addr show dev "$WAN" 2>/dev/null | grep -q ' 192\.168\.1\.'; then
    LAN_ADDRESS=192.168.2.1/24
  fi
fi
case $LAN_ADDRESS in */*) ;; *) die "LAN_ADDRESS needs a prefix, e.g. 192.168.1.1/24" ;; esac
PFX=$(printf '%s' "${LAN_ADDRESS%/*}" | cut -d. -f1-3)

say "Patronus LAN fix: LAN port $LAN -> $LAN_ADDRESS, DHCP pool $PFX.100-$PFX.249 (WAN: ${WAN:-unknown}, untouched)"

# 1. patronus.toml: [network] lan_interface + [firstboot] lan_address / pool
[ "$DRY" = 1 ] || cp -p "$TOML" "$TOML.bak-lan-dhcp-$STAMP"
python3 - "$TOML" "$LAN" "$LAN_ADDRESS" "$PFX" "$DRY" <<'PY'
import re, sys, tomllib
path, lan, addr, pfx, dry = sys.argv[1:]
text = open(path).read()
cur = tomllib.loads(text)
want = {"lan_address": addr, "dhcp_start": pfx + ".100", "dhcp_end": pfx + ".249"}
lines = text.splitlines()

def section_span(name):
    start = next((i for i, l in enumerate(lines) if re.match(r"^\s*\[%s\]\s*(#.*)?$" % re.escape(name), l)), None)
    if start is None:
        return None, None
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^\s*\[", lines[i])), len(lines))
    return start, end

def set_keys(name, kv):
    start, end = section_span(name)
    if start is None:
        if lines and lines[-1].strip():
            lines.append("")
        lines.append("[%s]" % name)
        start, end = len(lines) - 1, len(lines)
    for k, v in kv.items():
        new = '%s = "%s"' % (k, v)
        hit = next((i for i in range(start + 1, end) if re.match(r"^\s*%s\s*=" % k, lines[i])), None)
        if hit is None:
            lines.insert(start + 1, new); end += 1
        else:
            lines[hit] = new

net = cur.get("network", {})
if not (net.get("lan_interface") or net.get("lan_interfaces")):
    set_keys("network", {"lan_interface": lan})
set_keys("firstboot", want)
out = "\n".join(lines) + "\n"
tomllib.loads(out)  # never write a file that does not parse
if dry == "1":
    print("  (dry run) patronus.toml would get: [firstboot] " + ", ".join("%s=%s" % kv for kv in want.items()))
else:
    open(path, "w").write(out)
    print("  patronus.toml: [firstboot] lan_address, dhcp_start, dhcp_end set")
PY

# 2. dhcpcd.conf: global noipv4ll + denyinterfaces LAN at the top, no `interface LAN` block
if [ -f "$DHCPCD" ]; then
  [ "$DRY" = 1 ] || cp -p "$DHCPCD" "$DHCPCD.bak-lan-dhcp-$STAMP"
  python3 - "$DHCPCD" "$LAN" "$DRY" <<'PY'
import re, sys
path, lan, dry = sys.argv[1:]
out, skip, managed = [], False, False
for l in open(path).read().splitlines():
    if re.match(r"^# BEGIN console-menu %s$" % re.escape(lan), l): managed = True; continue
    if managed:
        if re.match(r"^# END console-menu %s$" % re.escape(lan), l): managed = False
        continue
    if re.match(r"^\s*interface\s+%s\s*$" % re.escape(lan), l): skip = True; continue
    if skip:
        if re.match(r"^\s*interface\s", l): skip = False
        else: continue
    if re.match(r"^\s*denyinterfaces\s+%s\s*$" % re.escape(lan), l) or re.match(r"^\s*noipv4ll\s*$", l) \
       or l.strip() == "# Patronus: the LAN port is managed by Patronus, not by dhcpcd":
        continue
    out.append(l)
head = ["# Patronus: the LAN port is managed by Patronus, not by dhcpcd", "noipv4ll", "denyinterfaces " + lan, ""]
new = "\n".join(head + out).rstrip("\n") + "\n"
if dry == "1":
    print("  (dry run) dhcpcd.conf would start with: noipv4ll / denyinterfaces " + lan)
else:
    open(path, "w").write(new)
    print("  dhcpcd.conf: global noipv4ll + denyinterfaces %s; old %s block removed" % (lan, lan))
PY
fi

# 3. release the port, restart dhcpcd, apply
say "Applying (the WAN may drop for a few seconds while dhcpcd restarts) ..."
run dhcpcd -x "$LAN" >/dev/null 2>&1 || true
if [ "$DRY" != 1 ]; then
  ip -4 -o addr show dev "$LAN" | awk '{print $4}' | grep '^169\.254\.' | while read -r a; do ip addr del "$a" dev "$LAN" || true; done
fi
if command -v rc-service >/dev/null 2>&1 && [ -e /etc/init.d/dhcpcd ]; then
  run rc-service dhcpcd restart >/dev/null 2>&1 || true
elif command -v systemctl >/dev/null 2>&1; then
  run systemctl restart dhcpcd >/dev/null 2>&1 || true
fi
sleep 3
run patronus apply

[ "$DRY" = 1 ] && { say "Dry run finished: nothing was changed."; exit 0; }

say ""
say "Result:"
ip -4 -br addr show dev "$LAN"
if ip -4 -o addr show dev "$LAN" | grep -q " ${LAN_ADDRESS%/*}/"; then
  if ip -4 -o addr show dev "$LAN" | grep -q ' 169\.254\.'; then
    say "WARNING: $LAN still also has a 169.254 address. Please send the output of:"
    say "  cat $DHCPCD; cat $TOML; ip -4 a; patronus apply"
    exit 1
  fi
  say "OK: $LAN is ${LAN_ADDRESS}. Unplug and replug the PC's cable (or renew its DHCP lease);"
  say "it should get an address in $PFX.100-$PFX.249. Web UI: https://${LAN_ADDRESS%/*}/"
else
  say "The LAN address did not come up. This box was probably set up once before, so the [firstboot]"
  say "settings were not used. Please send the output of:"
  say "  cat $DHCPCD; cat $TOML; ip -4 a; patronus apply"
  exit 1
fi
