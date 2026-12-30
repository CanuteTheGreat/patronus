#!/usr/bin/env python3
"""Refuse download/clone/image links to "patronus" that point at someone else's account.

Our product lives at github.com/CanuteTheGreat/patronus (mirror of git.canutethegreat.com/CanuteTheGreat/patronus)
and its images at git.canutethegreat.com/canutethegreat/patronus. A doc that says `wget github.com/patronus/...` or
`docker pull ghcr.io/patronus/...` sends a user to an account we do not own (it once did, in docs/CI_CD.md and
docs/DISASTER_RECOVERY.md). Rule: on a code host or registry, a URL that has "patronus" anywhere in it must belong to
CanuteTheGreat; example placeholders (YOUR_USERNAME, yourorg, myorg) are allowed.

  ci/check-foreign-links.py            # scan tracked files
  ci/check-foreign-links.py --self-test
Exit 1 with file:line list on a hit.
"""
import re, subprocess, sys

HOSTS = ("github.com", "raw.githubusercontent.com", "gist.github.com", "ghcr.io", "docker.io", "hub.docker.com",
         "quay.io", "gitlab.com", "bitbucket.org", "codeberg.org", "registry.hub.docker.com")
OURS = {"canutethegreat"}
PLACEHOLDER = {"your_username", "yourusername", "yourorg", "myorg", "your-org", "example", "<owner>", "owner"}
# host/owner/rest ; hub.docker.com/r/<owner>/..., ghcr.io/<owner>/..., docker.io/<owner>/...
URL = re.compile(r"(?<![\w.-])(?:https?://)?(%s)/([^\s\"'`<>)\],;]+)" % "|".join(re.escape(h) for h in HOSTS), re.I)
SELF = {"ci/check-foreign-links.py"}


def bad(line):
    out = []
    for m in URL.finditer(line):
        host, rest = m.group(1).lower(), m.group(2)
        if "patronus" not in (host + "/" + rest).lower():
            continue
        parts = rest.split("/")
        if host == "hub.docker.com" and parts[0] == "r":
            parts = parts[1:]
        owner = (parts[0] if parts else "").lower()
        if owner in OURS or owner in PLACEHOLDER:
            continue
        out.append(m.group(0))
    return out


def self_test():
    assert bad("wget https://github.com/patronus/patronus/releases/download/v1/x.tgz")
    assert bad("docker pull ghcr.io/patronus/patronus-sdwan:latest")
    assert bad("https://raw.githubusercontent.com/patronus/patronus/main/a.yaml")
    assert bad("github.com/patronus/releases/download/v1.0.0/p.tgz")
    assert bad("https://hub.docker.com/r/patronus/web")
    assert not bad("https://github.com/CanuteTheGreat/patronus/releases/download/v1/x.tgz")
    assert not bad("git clone https://github.com/CanuteTheGreat/patronus-overlay.git")
    assert not bad("git clone https://github.com/YOUR_USERNAME/patronus.git")
    assert not bad("https://github.com/hashicorp/terraform-plugin-framework")
    assert not bad("docker pull git.canutethegreat.com/canutethegreat/patronus:latest")
    print("check-foreign-links: self-test ok")


def main():
    if "--self-test" in sys.argv:
        return self_test()
    files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True).stdout.split(b"\0")
    hits = []
    for f in files:
        name = f.decode(errors="replace")
        if not name or name in SELF or name.endswith((".lock", ".png", ".jpg", ".svg", ".whl", ".gz", ".ico", ".woff2")):
            continue
        try:
            text = open(name, "rb").read().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for u in bad(line):
                hits.append(f"{name}:{n}: {u}")
    if hits:
        print("::error::links to an account that is not ours; the product is github.com/CanuteTheGreat/patronus "
              "(images: git.canutethegreat.com/canutethegreat/patronus):")
        print("\n".join(hits))
        return 1
    print("check-foreign-links: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
