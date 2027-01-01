#!/bin/bash
# test of the publish-token guard in ci/check-image-triggers.py: the real workflows are green; a copy where a publish step lost its `github.ref == 'refs/heads/main'`,
# or where the token sits in a job-level or workflow-level env, must be red.
set -u
R=$(cd "$(dirname "$0")/.." && pwd); C=$R/ci/check-image-triggers.py; N=embedded-images-nightly.yml
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; fail=0
ok() { echo "PASS: $*"; }; no() { echo "FAIL: $*"; fail=1; }
python3 -I "$C" >/dev/null 2>&1 && ok "the real workflows are green" || no "the real workflows are red"
mk() { rm -rf "$W/w"; mkdir -p "$W/w"; cp "$R"/.forgejo/workflows/*.yml "$W/w/"; }
red() { out=$(python3 -I "$C" "$W/w" 2>&1); rc=$?; [ $rc = 1 ] && case "$out" in *"$2"*) ok "$1";; *) no "$1: red but without '$2': $out";; esac || no "$1 (rc=$rc)"; }
# 1. every guard removed from the update-index steps
mk; python3 -I - "$W/w/$N" <<'P'
import sys,re
p=sys.argv[1]; s=open(p).read()
s=s.replace("github.ref == 'refs/heads/main' && github.event.inputs.publish != 'false'","github.event.inputs.publish != 'false'")
open(p,'w').write(s)
P
red "a publish step without the main guard is red" "without \`github.ref == 'refs/heads/main'\`"
# 2. a step that has the token and no if at all
mk; python3 -I - "$W/w/$N" <<'P'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("        if: ${{ github.ref == 'refs/heads/main' }}   # the publish token exists only in a step that runs on main\n","",1)
open(p,'w').write(s)
P
red "a publish step with no if at all is red" "without \`github.ref == 'refs/heads/main'\`"
# 3. the token in a job-level env
mk; python3 -I - "$W/w/$N" <<'P'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("    env:\n      ISO_STALL_MIN: '90'\n","    env:\n      UPDATE_PUBLISH_TOKEN: ${{ secrets.UPDATE_PUBLISH_TOKEN }}\n      ISO_STALL_MIN: '90'\n",1)
open(p,'w').write(s)
P
red "the token in a job-level env is red" "job-level env"
# 4. the token in another workflow's step
mk; cat > "$W/w/other.yml" <<'P'
name: other
on: [push]
jobs:
  j:
    runs-on: linux
    steps:
      - run: echo hi
        env:
          UPDATE_PUBLISH_TOKEN: ${{ secrets.UPDATE_PUBLISH_TOKEN }}
P
red "the token in a step of any other workflow without the guard is red" "other.yml"
[ $fail = 0 ] && echo "publish guard test: ok" || echo "publish guard test: FAILED"; exit $fail
