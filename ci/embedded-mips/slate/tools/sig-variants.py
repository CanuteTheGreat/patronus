#!/usr/bin/env python3
"""sig-variants.py <good.tar> <outdir> [--foreign GNUPGHOME]: derive the images patronus-flash must REFUSE from one good signed sysupgrade tar.

  unsigned.tar    the patronus_sig is dropped from the fwtool metadata
  tampered.tar    the root is changed and patronus.sha256 re-made to match, the ORIGINAL signature kept (what an attacker without the key can do)
  rootswap.tar    the root is changed, patronus.sha256 and the signature untouched (a corrupt/modified download)
  wrongboard.tar  the metadata lists another board (signature kept)
  extra.tar       one more member in the tar (signature kept)
  foreign.tar     patronus.sha256 signed by the first secret key of GNUPGHOME (a valid signature, but not by the release key): --foreign only

Used by tests/run.sh (test keys) and qemu-bundle.sh (the real release-signed image). stdlib + gpg for --foreign."""
import hashlib, io, json, os, struct, subprocess, sys, tarfile
sys.dont_write_bytecode = True   # the repo dir may be a root-owned build mount
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
import fwmeta


def split(path):
    data = open(path, "rb").read()
    meta = fwmeta.read(data)
    assert meta is not None, "no fwtool metadata"
    size = struct.unpack(">IIB3xI", data[-16:])[3]
    return data[: len(data) - size], meta


def members(body):
    out = []
    with tarfile.open(fileobj=io.BytesIO(body)) as t:
        for m in t.getmembers():
            out.append((m, t.extractfile(m).read() if m.isfile() else None))
    return out


def build(ms):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        for m, d in ms:
            m.size = len(d) if d is not None else 0
            t.addfile(m, io.BytesIO(d) if d is not None else None)
    return b.getvalue()


def emit(path, body, meta):
    payload = b"\0" * 8 + (json.dumps(meta) + "\n").encode()
    open(path, "wb").write(body + payload + fwmeta.trailer_for(body, payload))


def with_file(ms, name, fn):
    out = []
    for m, d in ms:
        if m.name.endswith("/" + name):
            d = fn(d)
        out.append((m, d))
    return out


def sha_lines(ms):
    d = dict((m.name.rsplit("/", 1)[-1], x) for m, x in ms if m.isfile())
    return d


def main():
    good, outd = sys.argv[1], sys.argv[2]
    foreign = sys.argv[sys.argv.index("--foreign") + 1] if "--foreign" in sys.argv else None
    os.makedirs(outd, exist_ok=True)
    body, meta = split(good)
    ms = members(body)
    # unsigned
    m2 = json.loads(json.dumps(meta)); m2.pop("patronus_sig", None)
    emit(f"{outd}/unsigned.tar", body, m2)
    # rootswap: root changed, nothing else
    ms2 = with_file(ms, "root", lambda d: d + b"tampered")
    emit(f"{outd}/rootswap.tar", build(ms2), meta)

    # tampered: root changed AND patronus.sha256 re-made, signature kept
    def remake(ms_in):
        files = sha_lines(ms_in)
        txt = "".join(f"{hashlib.sha256(files[n]).hexdigest()}  {n}\n" for n in ("kernel", "root", "patronus-release"))
        return with_file(ms_in, "patronus.sha256", lambda d: txt.encode())
    ms3 = remake(with_file(ms, "root", lambda d: d + b"tampered"))
    emit(f"{outd}/tampered.tar", build(ms3), meta)
    # wrongboard
    m4 = json.loads(json.dumps(meta)); m4["supported_devices"] = ["glinet,gl-other-board"]
    emit(f"{outd}/wrongboard.tar", body, m4)
    # extra member
    ti = tarfile.TarInfo(ms[0][0].name.split("/")[0] + "/extra"); ti.mode = 0o644
    emit(f"{outd}/extra.tar", build(ms + [(ti, b"x")]), meta)
    if foreign:
        sha = sha_lines(ms)["patronus.sha256"]
        p = subprocess.run(["gpg", "--homedir", foreign, "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "", "--detach-sign", "-o", "-"],
                           input=sha, capture_output=True, check=True)
        m5 = json.loads(json.dumps(meta)); import base64; m5["patronus_sig"] = base64.b64encode(p.stdout).decode()
        emit(f"{outd}/foreign.tar", body, m5)
    print("variants:", " ".join(sorted(os.listdir(outd))))


main()
