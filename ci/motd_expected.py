"""motd_expected.py: the login-message text a Patronus image MUST show, read from the product (never a word typed into a test).

The tier name an installed system prints ("Patronus <tier> tier - <host>") is PATRONUS_TIER of /etc/patronus-release, written by the image
ebuild (gentoo/live-iso/project/image/patronus-image.ebuild) and by net-firewall/patronus; the sentence around it is rendered by the shipped
generator net-firewall/patronus-motd/files/patronus-motd. Run 60585 (2026-12-25) refused server-openrc-x86_64 because installed_firstrun.py
still wanted the old word "full" (what the generator printed before every tier had a release file) while the image says "standard".

    image_tier()     PATRONUS_TIER both ebuilds write (they must agree)
    header(tier)     the generator's own header text for that tier, e.g. "Patronus standard tier"
    expected()       header(image_tier())
Used by tools/vmtest/scenarios/installed_firstrun.py (the installed-firstrun check) and by ci/check-motd-tier-text.py (iso-guard).
"""
import os
import re
import subprocess
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
EBUILDS = ("gentoo/live-iso/project/image/patronus-image.ebuild", "gentoo/net-firewall/patronus/patronus-9999.ebuild")
GENERATOR = "gentoo/net-firewall/patronus-motd/files/patronus-motd"


def ebuild_tiers():
    """{ebuild path: PATRONUS_TIER it writes into the release file}"""
    out = {}
    for rel in EBUILDS:
        with open(os.path.join(ROOT, rel)) as f:
            m = re.search(r'(?m)^\s*echo "PATRONUS_TIER=([a-z]+)"', f.read())
        if not m:
            raise SystemExit(f"{rel}: no PATRONUS_TIER written into the release file")
        out[rel] = m.group(1)
    return out


def image_tier():
    t = ebuild_tiers()
    if len(set(t.values())) != 1:
        raise SystemExit(f"the image and package ebuilds disagree on PATRONUS_TIER: {t}")
    return next(iter(t.values()))


def header(tier):
    """First line of the generator's login message, rendered against a release file that names `tier`, minus the host name."""
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "etc"))
        with open(os.path.join(root, "etc", "patronus-release"), "w") as f:
            f.write(f"PATRONUS_TIER={tier}\n")
        env = dict(os.environ, PATRONUS_MOTD_ROOT=root, PATRONUS_MOTD_DEFDEV="", PATRONUS_MOTD_IP=os.devnull)
        p = subprocess.run(["sh", os.path.join(ROOT, GENERATOR), "motd"], env=env, capture_output=True, text=True, timeout=60)
    for l in p.stdout.splitlines():
        m = re.match(r"\s*(Patronus \S+ tier) - ", l)
        if m:
            return m.group(1)
    raise SystemExit(f"the login-message generator printed no 'Patronus <tier> tier - <host>' line (rc={p.returncode}): {p.stdout[:200]!r} {p.stderr[:200]!r}")


def expected():
    return header(image_tier())


if __name__ == "__main__":
    print(expected())
