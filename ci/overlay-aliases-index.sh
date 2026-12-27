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

# overlay_prune_builds PKGDIR KEEP: in the git index (GIT_INDEX_FILE) keep the newest KEEP real published builds (`_p<12-digit stamp>`), turn every older one
# into an ALIAS ebuild instead of deleting it. A system that updated to a build on the daily track and later moved to stable or testing has it installed;
# the unmask of the installed version needs an ebuild (2026-12-27). Aliases are not builds: not counted, never pruned again. Sets $keepset (the kept
# real builds, newest first) for the Manifest.
overlay_prune_builds() {
  local pkg=$1 keep=$2 here allb p pv ab
  here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  allb=$(git ls-files -- "$pkg/" | grep -E '_p[0-9]{12}(-r[0-9]+)?\.ebuild$' | while read -r p; do
    git cat-file -p ":$p" | grep '^# IMAGE-BUILD ALIAS' >/dev/null || echo "$p"; done)
  keepset=$(printf '%s\n' "$allb" | sed '/^$/d' | sort -V -r | head -n "$keep")
  for p in $allb; do
    case $'\n'"$keepset"$'\n' in *$'\n'"$p"$'\n'*) ;; *)
      pv=${p##*/patronus-}; pv=${pv%.ebuild}
      ab=$(python3 -I "$here/overlay-aliases.py" render "$pv" | git hash-object -w --stdin) || { echo "cannot render the alias of $pv" >&2; return 1; }
      git update-index --cacheinfo "100644,$ab,$p" ;;
    esac
  done
}
