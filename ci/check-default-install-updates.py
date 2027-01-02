#!/usr/bin/env python3
"""Release alarm (2026-12-31): an install with the DEFAULT update settings (Stable, In-series, chosen by nobody) must be offered the
newest published build that applies, from every build a published image can carry, on every published image and board.

  check-default-install-updates.py --cli PATRONUS-CLI --overlay DIR [--index update-index.json] [--report out.json] [--flavours LIST]

--cli      the REAL patronus-cli (the one of the newest payload, or the one the CI just built): the decision is made by the same Rust code
           the machines run (`patronus update status`), nothing here re-implements it. Only the EXPECTATION is computed here, from the files.
--overlay  the overlay as machines sync it (the published patronus-overlay, or gentoo/ of main): net-firewall/patronus/patronus-*.ebuild.
           Standard tier: every ebuild is a build an image can carry (a daily, the release), one machine per published ISO flavour.
--index    the published signed update index of the small routers (update-index.json): every (board, init) in it is a machine; its entries
           are the builds those images carry. Absent or without entries: the embedded boards cannot be checked and the run SAYS so
           (a line "embedded: ..."; with --require-embedded it is red: the routers would never be offered anything).

For every installed build older than the newest one of its machine, a fresh default install is set up as the installer writes it
(PATRONUS_INSTALLER_UPDATE_FILE with ORIGIN=default), the CLI says what the next update run installs, and that must be the newest published
build the rules allow: while no Stable release is newer than the installed daily build, the newest build of its series on the Daily track (and
any series when the track has no build at all for the machine); once a release is newer, the newest release of the installed series.
Then the result is followed update after update to where it stops: that is what a default install of that image really ends up with.
Exit 1 with one line per build that would be left behind (FAIL RELEASE ALARM ...): the published builds do not reach the machines.
"""
import argparse
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = "net-firewall/patronus"
STD_FLAVOURS = "server-openrc-x86_64,server-openrc-aarch64,server-systemd-x86_64,server-systemd-aarch64"


def load_index_lib():
    spec = importlib.util.spec_from_file_location("update_index", os.path.join(HERE, "update-index.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


U = load_index_lib()
vkey, series, kind_of = U.vkey, U.series, U.kind_of


def overlay_versions(overlay):
    """ebuild versions of the overlay, the live one excluded."""
    for base in (overlay, os.path.join(overlay, "gentoo")):
        d = os.path.join(base, PKG)
        if os.path.isdir(d):
            out = []
            for n in os.listdir(d):
                m = re.match(r"^patronus-(.+)\.ebuild$", n)
                if m and m.group(1) != "9999" and U.VERSION_RE.match(m.group(1)):
                    out.append(m.group(1))
            return sorted(set(out), key=vkey)
    return []


def expected(inst, versions):
    """What the next update run must install for a default install on `inst`, from `versions` of this machine (or None)."""
    rel = [v for v in versions if kind_of(v) == "stable"]
    if not rel:
        # Stable has no release for this machine: the nearest track that has a build is followed and the series rule does not hold it back
        pool, ser = versions, None
    elif kind_of(inst) == "daily" and not any(vkey(r) > vkey(inst) for r in rel):
        # installed from a daily image, no Stable release newer than it: follows Daily (in-series)
        pool, ser = versions, series(inst)
    else:
        pool, ser = rel, series(inst)
    cand = [v for v in pool if vkey(v) > vkey(inst) and (ser is None or series(v) == ser)]
    return max(cand, key=vkey) if cand else None


class StoreMissing(Exception):
    pass


class Rig:
    """One throw-away machine: store, package database and release file as the CLI reads them."""

    def __init__(self, cli, tier, board, init, overlay, index):
        self.cli, self.tier, self.board, self.init = cli, tier, board, init
        self.dir = tempfile.mkdtemp(prefix="default-install-")
        self.seen = {}
        self.env = dict(os.environ)
        self.db = os.path.join(self.dir, "config.db")
        self.vdb = os.path.join(self.dir, "vdb")
        rel = os.path.join(self.dir, "patronus-release")
        with open(rel, "w") as f:
            f.write(f"PATRONUS_TIER={tier}\n" + (f"BOARD={board}\nINIT={init}\n" if tier == "embedded" else ""))
        inst = os.path.join(self.dir, "10-installer.conf")
        with open(inst, "w") as f:
            f.write("TRACK=stable\nUPDATES=in-series\nORIGIN=default\n")
        self.env.update(PATRONUS_VDB=self.vdb, PATRONUS_RELEASE_FILE=rel, PATRONUS_INSTALLER_UPDATE_FILE=inst,
                        PATRONUS_DB=self.db, NO_COLOR="1")
        if tier == "embedded":
            self.env["PATRONUS_UPDATE_INDEX"] = index
        # create the store (migrations), then point the updater at the overlay
        r = subprocess.run([cli, "--db", self.db, "update", "settings"], env={**self.env, "PATRONUS_INSTALLER_UPDATE_FILE": "/nonexistent"},
                           capture_output=True, text=True, timeout=120)
        c = sqlite3.connect(self.db, timeout=20)
        if not c.execute("SELECT 1 FROM sqlite_master WHERE name='system_config'").fetchone():
            c.close()
            raise StoreMissing((r.stderr or r.stdout).strip()[-300:] or "no output")
        c.execute("INSERT INTO system_config (key, value, updated_at) VALUES ('update.repo_location', ?, strftime('%s','now')) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (self.overlay_root(overlay),))
        c.commit()
        c.close()

    @staticmethod
    def overlay_root(overlay):
        g = os.path.join(overlay, "gentoo")
        return os.path.abspath(g if os.path.isdir(os.path.join(g, PKG)) else overlay)

    def offered(self, installed):
        """(what the next run installs or None, the words `update status` gives) for a default install of `installed`."""
        if installed in self.seen:
            return self.seen[installed]
        shutil.rmtree(self.vdb, ignore_errors=True)
        os.makedirs(os.path.join(self.vdb, "net-firewall", f"patronus-{installed}"))
        r = subprocess.run([self.cli, "--db", self.db, "update", "status"], env=self.env, capture_output=True, text=True, timeout=120)
        out = r.stdout
        m = re.search(r"^Will install:\s*(\S+)\s*$", out, re.M)
        self.seen[installed] = ((m.group(1) if m else None), out)
        return self.seen[installed]

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def follow(rig, start):
    """Update after update until nothing more is offered: what a default install of `start` ends up with."""
    cur, hops = start, 0
    while hops < 50:
        nxt, _ = rig.offered(cur)
        if not nxt:
            return cur
        cur, hops = nxt, hops + 1
    return cur


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--overlay", required=True)
    ap.add_argument("--index", default="")
    ap.add_argument("--report", default="")
    ap.add_argument("--flavours", default=STD_FLAVOURS)
    ap.add_argument("--require-embedded", action="store_true")
    ap.add_argument("--release-images", action="store_true", help="a plain release is also an image somebody installs from (none is published today)")
    ap.add_argument("--allow-old-cli", action="store_true", help="a cli that does not know the rule yet (an old payload) is a NOTE, not a failure")
    a = ap.parse_args()
    cli = os.path.abspath(a.cli)

    machines = []  # (label, tier, board, init, versions)
    std = overlay_versions(a.overlay)
    if not std:
        print(f"FAIL: the overlay {a.overlay} offers no patronus build at all")
        return 1
    for fl in [f for f in a.flavours.split(",") if f]:
        machines.append((f"image patronus-{fl}", "standard", "", "", std))
    emb_note = ""
    idx = None
    if a.index and os.path.exists(a.index):
        idx = json.load(open(a.index))
    if idx and idx.get("entries"):
        boards = sorted({(e.get("board", ""), e.get("init", "")) for e in idx["entries"] if e.get("tier", "embedded") == "embedded"})
        for board, init in boards:
            vs = sorted({e["version"] for e in idx["entries"]
                         if e.get("tier", "embedded") == "embedded" and e.get("board", "") == board and e.get("init", "") == init}, key=vkey)
            machines.append((f"board {board} ({init or 'any init'})", "embedded", board, init, vs))
    else:
        emb_note = ("embedded: no published update index" + (f" ({a.index})" if a.index else "") +
                    ": the small routers (GL-AX1800, GL-AR750S) are offered nothing by any update until one is published")

    bad, checked, rows, rigs = 0, 0, [], {}
    overall_worst, newest_all = None, None
    try:
        for label, tier, board, init, vs in machines:
            key = (tier, board, init)
            if key not in rigs:
                try:
                    rigs[key] = Rig(cli, tier, board, init, a.overlay, a.index)
                except StoreMissing as e:
                    print(f"FAIL RELEASE ALARM: the cli did not create its store, nothing could be checked: {e}")
                    return 1
            rig = rigs[key]
            newest = max(vs, key=vkey)
            newest_all = newest if newest_all is None or vkey(newest) > vkey(newest_all) else newest_all
            ends = {}
            installs = [v for v in vs if kind_of(v) != "stable" or a.release_images]
            if not installs:
                # main's own tree carries the release and the live ebuild only, the daily builds live in the published overlay (76024)
                # (main's tree = OVERLAY/gentoo/...). The published overlay without any is a fault: no installed machine would get an update.
                if os.path.isdir(os.path.join(a.overlay, "gentoo", PKG)):
                    print(f"NOTE {label}: main's own tree lists no build a published image carries: nothing to check here")
                else:
                    bad += 1
                    print(f"FAIL RELEASE ALARM: {label}: the published overlay offers no daily build at all")
                continue
            if a.allow_old_cli and installs and "Newer:" not in rig.offered(installs[0])[1]:
                print(f"NOTE {label}: this patronus-cli does not have the default-install rule yet (an older payload): not checked")
                continue
            for inst in installs:
                want = expected(inst, vs) if inst != newest else None
                got, out = rig.offered(inst)
                checked += 1
                if got != want:
                    bad += 1
                    why = next((l.strip() for l in out.splitlines() if l.startswith(("Newer:", "Following:"))), "")
                    print(f"FAIL RELEASE ALARM: {label}: installed {inst}, default settings: the update run takes {got or 'nothing'}, "
                          f"the newest published build that applies is {want or 'none (up to date)'}; newest published {newest}. {why}")
                ends[inst] = follow(rig, inst)
            worst = min(ends.values(), key=vkey)
            rows.append({"machine": label, "tier": tier, "builds": len(installs), "newest_published": newest,
                         "oldest_install_ends_on": worst, "oldest_build": installs[0]})
            print(f"{'ok  ' if worst == newest else 'NOTE'} {label}: {len(installs)} image builds, newest {newest}; the oldest ({installs[0]}) ends on {worst}")
            if overall_worst is None or vkey(worst) < vkey(overall_worst):
                overall_worst = worst
    finally:
        for r in rigs.values():
            r.close()
    if emb_note:
        print(("FAIL " if a.require_embedded else "NOTE ") + emb_note)
        if a.require_embedded:
            bad += 1
    rep = {"boards_checked": len(machines), "builds_checked": checked, "newest_published": newest_all,
           "default_install_gets": overall_worst, "alarms": bad, "machines": rows, "embedded_note": emb_note}
    if a.report:
        json.dump(rep, open(a.report, "w"), indent=1)
    if not bad and not checked:
        print("NOTE nothing was checked")
        return 0
    if bad:
        print(f"FAIL: {bad} of {checked} installed builds are left behind by the default settings")
        return 1
    print(f"ok   every installed build ({checked}, {len(machines)} machines) with the default settings gets the newest build that applies; "
          f"worst default install ends on {overall_worst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
