#!/usr/bin/env python3
"""Every `patronus` command is classified in crates/patronus-cli/tests/golden/truthful.txt (stdlib only, seconds).

The Rust test `every_command_is_classified` (crates/patronus-cli/tests/truthful.rs) says the same, but it runs in the
unit-test shards, an hour into a run, and only on the tree of the branch: a branch that was cut before truthful.txt
existed, or that adds a command while another branch adds one too, learns about the missing line when it lands.
This check reads the two golden files, so it takes seconds, and with --merge-main it does so on the tree the branch
will have once it is on main (a trial merge of origin/main into a scratch checkout).

  check-command-registry.py                 the working tree
  check-command-registry.py --merge-main    the working tree merged with origin/main (what the landing run will test)
  check-command-registry.py --self-test
"""
import os, subprocess, sys, tempfile

SURFACE = "crates/patronus-cli/tests/golden/cli-surface.txt"
REGISTRY = "crates/patronus-cli/tests/golden/truthful.txt"


def leaves(text):
    """Same rule as leaves() in truthful.rs: every command path without a sub-command, no `help` pseudo-commands."""
    allp = []
    for l in text.splitlines():
        if l.startswith("=== patronus"):
            p = l[len("=== patronus"):].split(" hidden=")[0].strip()
            if p:
                allp.append(p)
    return sorted(
        p for p in set(allp)
        if "help" not in p.split(" ") and not any(q.startswith(p + " ") for q in allp)
    )


def registry(text):
    reg = {}
    for l in text.splitlines():
        if l.strip() and not l.startswith("#"):
            p, _, k = l.partition("\t")
            reg[p] = k.strip()
    return reg


def problems(surface, reg_text):
    reg = registry(reg_text)
    lv = leaves(surface)
    out = []
    missing = [p for p in lv if p not in reg]
    if missing:
        out.append(
            "new command(s) without a line in %s:\n  %s\n"
            "Add one line `<command path><TAB><kind>` per command, kind = read | service | removed | change, e.g.\n"
            "  %s\t%s\n"
            "A `change` also needs a scenario in crates/patronus-cli/tests/truthful.rs (SCENARIOS) that runs it "
            "against a real store and proves it changed something or failed."
            % (REGISTRY, "\n  ".join(missing), missing[0], "change")
        )
    gone = [p for p in reg if p not in set(lv)]
    if gone:
        out.append("%s lists commands that do not exist (remove the lines):\n  %s" % (REGISTRY, "\n  ".join(gone)))
    bad = [p for p, k in reg.items() if k not in ("read", "service", "removed", "change")]
    if bad:
        out.append("%s: unknown kind for: %s" % (REGISTRY, ", ".join(bad)))
    return out


def run(*a, cwd=None):
    return subprocess.run(a, cwd=cwd, capture_output=True, text=True)


def check_tree(root):
    for f in (SURFACE, REGISTRY):
        if not os.path.exists(os.path.join(root, f)):
            print("check-command-registry: %s is missing" % f)
            return 1
    pr = problems(open(os.path.join(root, SURFACE)).read(), open(os.path.join(root, REGISTRY)).read())
    for p in pr:
        print("check-command-registry: " + p)
    return 1 if pr else 0


def merge_main():
    if run("git", "rev-parse", "--verify", "-q", "origin/main").returncode:
        print("check-command-registry: no origin/main here, checking the tree as it is")
        return check_tree(".")
    with tempfile.TemporaryDirectory() as tmp:
        wt = os.path.join(tmp, "wt")
        if run("git", "worktree", "add", "-q", "--detach", wt, "HEAD").returncode:
            return check_tree(".")
        try:
            env = dict(os.environ, GIT_AUTHOR_NAME="ci", GIT_AUTHOR_EMAIL="ci@localhost", GIT_COMMITTER_NAME="ci", GIT_COMMITTER_EMAIL="ci@localhost")
            m = subprocess.run(["git", "merge", "--no-commit", "--no-ff", "-q", "origin/main"], cwd=wt, capture_output=True, text=True, env=env)
            if m.returncode:
                run("git", "merge", "--abort", cwd=wt)
                print("check-command-registry: the branch does not merge with origin/main cleanly (rebase it); checking the tree as it is")
                return check_tree(".")
            print("check-command-registry: checking the branch merged with origin/main")
            return check_tree(wt)
        finally:
            run("git", "worktree", "remove", "--force", wt)


def self_test():
    s = "=== patronus a hidden=false aliases=[]\n=== patronus a b hidden=false\n=== patronus a c hidden=false\n=== patronus help hidden=false\n=== patronus a help b hidden=false\n"
    assert leaves(s) == ["a b", "a c"], leaves(s)
    assert problems(s, "a b\tread\na c\tchange\n") == []
    p = problems(s, "a b\tread\n")
    assert len(p) == 1 and "a c\tchange" in p[0] and REGISTRY in p[0], p
    assert len(problems(s, "a b\tread\na c\tchange\nx y\tread\n")) == 1
    assert len(problems(s, "a b\tread\na c\tmaybe\n")) == 1
    print("check-command-registry: self-test ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    sys.exit(merge_main() if "--merge-main" in sys.argv else check_tree("."))
