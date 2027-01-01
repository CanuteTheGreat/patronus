#!/usr/bin/env python3
"""The CI base image must already contain the dependencies of every USE flag the Gentoo Docker Build emerges.

rust-ci.yml (gentoo-docker-build) emerges with USE_ALL; Dockerfile.ci-base pre-installs the dependencies for its PATRONUS_USE.
A flag in USE_ALL that the base lacks makes `emerge --onlydeps` in every Gentoo Docker Build compile that flag's
dependencies from source whenever its BuildKit layer is not cached (boost-1.91 alone is 35 min).

usage: check-ci-base-use.py [--self-test]      (run from the repository root)
"""
import re
import sys


def use_all(workflow_text):
    m = re.search(r'^\s*USE_ALL="([^"]+)"', workflow_text, re.M)
    if not m:
        raise SystemExit("check-ci-base-use: no USE_ALL=\"...\" line in rust-ci.yml")
    return m.group(1).split()


def base_use(dockerfile_text):
    m = re.search(r'^ARG PATRONUS_USE="([^"]+)"', dockerfile_text, re.M)
    if not m:
        raise SystemExit('check-ci-base-use: no ARG PATRONUS_USE="..." line in Dockerfile.ci-base')
    return m.group(1).split()


def missing(workflow_text, dockerfile_text):
    have = set(base_use(dockerfile_text))
    return [f for f in use_all(workflow_text) if f not in have]


def self_test():
    wf = '  USE_ALL="web cli kea-ddns systemd"\n'
    assert missing(wf, 'ARG PATRONUS_USE="web cli kea-ddns systemd"\n') == []
    assert missing(wf, 'ARG PATRONUS_USE="web cli systemd"\n') == ["kea-ddns"]
    assert missing(wf, 'ARG PATRONUS_USE="systemd web kea-ddns cli extra"\n') == []
    print("check-ci-base-use self-test ok")


def main():
    if "--self-test" in sys.argv:
        return self_test()
    lack = missing(open(".forgejo/workflows/rust-ci.yml").read(), open("Dockerfile.ci-base").read())
    if lack:
        print("::error::Dockerfile.ci-base PATRONUS_USE lacks %s (in rust-ci.yml USE_ALL): every Gentoo Docker Build would "
              "compile their dependencies from source (boost is 35 min). Add them to the base image." % " ".join(lack))
        sys.exit(1)
    print("ok: Dockerfile.ci-base covers every USE flag of the Gentoo Docker Build (%d flags)" % len(use_all(open(".forgejo/workflows/rust-ci.yml").read())))


main()
