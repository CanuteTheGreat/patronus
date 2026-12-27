# Source this. overlay_add_aliases VERSION: in the git index named by GIT_INDEX_FILE (the overlay tree being built), create the
# image-build alias ebuilds (ci/overlay-aliases.py) of the days that have none, then refuse the tree (return 1) when a day is still
# missing. Used by ci/overlay-tree.sh (overlay-sync.yml) and ci/payload-publish.sh, so NO publication path can push an overlay in which
# the version an installed image carries has no visible ebuild (CI run 63170).
overlay_add_aliases() {
  local ver=$1 here want n pv blob
  here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  want=$(git ls-files -- net-firewall/patronus/ | sed 's|.*/||' | python3 -I "$here/overlay-aliases.py" missing --version "$ver") || return 1
  for n in $want; do
    pv=${n#patronus-}; pv=${pv%.ebuild}
    blob=$(python3 -I "$here/overlay-aliases.py" render "$pv" | git hash-object -w --stdin) || return 1
    git update-index --add --cacheinfo "100644,$blob,net-firewall/patronus/$n" || return 1
  done
  git ls-files -- net-firewall/patronus/ | sed 's|.*/||' | python3 -I "$here/overlay-aliases.py" check >&2
}
