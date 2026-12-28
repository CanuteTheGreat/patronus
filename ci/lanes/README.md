# CI lanes: one file per lane

Add a lane = add ONE file; never edit rust-ci.yml, a `&&` chain or another lane.

    ci/lanes/lint.d/<name>.lane    runs in rust-ci.yml job "Format + Clippy + Security Audit" (cheap repo lints, no image)
    ci/lanes/image.d/<name>.lane   runs in job "gentoo-docker-build" after the image is built; $IMAGE = patronus/web:<sha>

File: first line `# lane: <target> <what it proves>`, then a bash snippet (`bash -euo pipefail`, cwd = repo root).
Every lane of a target runs even when one fails; the step is red when any failed, when the target has no lane, or when a lane file is
malformed (wrong extension, missing/mismatched header). `python3 ci/lanes/run.py --check` (lane lint/lanes-check) is red for a
`*.d` directory no workflow step runs and for a workflow step naming a target without lanes: a lane is never silently missing.
Light tier: the lint target runs on every branch push; the image target is in the x86 matrix and runs in the landing run (tier=full).
The same one-file-per-entry rule: docs/claims/Cn.txt (README claims), docs/privileges.d/*.entry (PRIVILEGES.md),
ci/netlab/needs.d/*.copy (files a netlab scenario needs inside the container), ci/netlab/feature-lanes.d/<letter> (feature lane letters).

Other shared lists now one file per entry (adding one touches no shared file):
- `docs/claims/Cn.txt` one README claim row each (ci/claims-check.sh reads the directory; a row added to docs/claims-ledger.txt is refused).
- `PRIVILEGES.d/<name>.entry` one PRIVILEGES entry each (ci/privgate.py reads it; bullets in PRIVILEGES.md still work but new ones belong here).
- `ci/netlab/needs.d/<name>.copy` a file a netlab scenario needs inside the container (one repo path per file).
- `ci/netlab/feature-lanes.d/<letter>` a netlab feature-lane letter (run.sh and shard.py both read it).
