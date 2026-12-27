#!/bin/bash
# Print the git tree id of the published Patronus overlay: gentoo/ of HEAD reduced to the Portage parts
# (metadata/, profiles/ and every category directory that holds ebuilds). Used by .forgejo/workflows/overlay-sync.yml;
# writes nothing but git objects (a temporary index).
#
# GENERATED files live only in the overlay repository, never in gentoo/ of main: the published product versions
# net-firewall/patronus/patronus-<ver>_p<12-digit stamp>.ebuild and the Manifest next to them (ci/payload-publish.sh cuts them
# when the nightly payload is published). When OVERLAY_REMOTE_REF names the overlay's current commit, those files are carried over
# unchanged, so a sync of main never deletes a published version. Without it the tree is the plain filtered gentoo/ tree.
#
# Also GENERATED here: one image-build alias ebuild per day (net-firewall/patronus/patronus-<ver>_p<YYYYMMDD>.ebuild, ci/overlay-aliases.py),
# so the version an installed image carries stays visible to Portage on the stable and testing tracks (CI run 63170). Existing ones are
# carried over unchanged and never pruned; missing days (and tomorrow) are created from the image template. The tree is refused
# (exit 1) when a day still has none.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
idx=$(mktemp); trap 'rm -f "$idx"' EXIT
export GIT_INDEX_FILE=$idx
git read-tree --empty
keep=(metadata profiles)
for d in gentoo/*/; do
  c=$(basename "$d")
  case "$c" in metadata|profiles) continue ;; esac
  # a category: name like net-firewall / acct-user / sec-keys with <pkg>/<pkg>-<ver>.ebuild below it
  [[ "$c" =~ ^[a-z0-9]+-[a-z0-9]+$ ]] || continue
  compgen -G "gentoo/$c/*/*.ebuild" >/dev/null || continue
  keep+=("$c")
done
for k in "${keep[@]}"; do
  git read-tree --prefix="$k/" "HEAD:gentoo/$k"
done
if [ -n "${OVERLAY_REMOTE_REF:-}" ]; then
  # files that only the overlay repository itself owns (its own CI) are never deleted by a sync either
  git ls-tree -r "$OVERLAY_REMOTE_REF" -- .ci/ .forgejo/ | while IFS=$'\t' read -r meta path; do
    set -- $meta
    git update-index --add --cacheinfo "$1,$3,$path"
  done
  git ls-tree -r "$OVERLAY_REMOTE_REF" -- net-firewall/patronus/ | while IFS=$'\t' read -r meta path; do
    f=${path##*/}
    case "$f" in
      Manifest|patronus-*_p[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9].ebuild|patronus-*_p[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-r[0-9]*.ebuild|patronus-*_p[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9].ebuild|patronus-*_p[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-r[0-9]*.ebuild)
        set -- $meta
        git update-index --add --cacheinfo "$1,$3,$path" ;;
    esac
  done
fi
# image-build aliases for the days that have none yet (the workspace version is the version an image built today carries)
. ci/overlay-aliases-index.sh
ver=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
[ -n "$ver" ] || { echo "overlay-tree: no workspace version in Cargo.toml" >&2; exit 1; }
overlay_add_aliases "$ver"
git write-tree
