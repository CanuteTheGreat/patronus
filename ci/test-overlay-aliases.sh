#!/usr/bin/env bash
# The overlay carries an image-build alias ebuild for every day an image can have been built on (ci/overlay-aliases.py), and the
# publication gate refuses an overlay that lacks one (CI run 63170). Pure git + python, no Portage (ci/test-overlay-resolves.sh proves
# the Portage side).
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL overlay-aliases: $*" >&2; exit 1; }
export OVERLAY_ALIAS_TODAY=20270105
tree=$(bash ci/overlay-tree.sh 2>/dev/null) || fail "the overlay tree could not be built"
names=$(git ls-tree --name-only "$tree:net-firewall/patronus/")
# every day from the first image with track masks to tomorrow, once
for d in 20261224 20261225 20261226 20261231 20270101 20270105 20270106; do
  grep -qx "patronus-0.2.0_p$d.ebuild" <<<"$names" || fail "no alias for $d"
done
grep -qx 'patronus-0.2.0_p20270107.ebuild' <<<"$names" && fail "an alias beyond tomorrow"
# an alias is the image template (same IUSE and dependencies: nothing to rebuild) without payload, and refuses to be merged
a=$(git show "$tree:net-firewall/patronus/patronus-0.2.0_p20261226.ebuild")
t=$(cat gentoo/live-iso/project/image/patronus-image.ebuild)
[ "$(sed -n '/^IUSE=/p' <<<"$a")" = "$(sed -n '/^IUSE=/p' <<<"$t")" ] || fail "alias IUSE differs from the image template"
[ "$(sed -n '/^RDEPEND=/,/^"/p' <<<"$a")" = "$(sed -n '/^RDEPEND=/,/^"/p' <<<"$t")" ] || fail "alias RDEPEND differs from the image template"
grep -q '^PATRONUS_PAYLOAD_PUBLISHED=""' <<<"$a" || fail "an alias must not be a published build"
grep -q '^pkg_pretend() {' <<<"$a" || fail "an alias must refuse to be installed"
# an existing alias is carried over unchanged, whatever the template says today (an image of that day was built from the template of that day)
idx=$(mktemp); trap 'rm -f "$idx"' EXIT
export GIT_INDEX_FILE=$idx
git read-tree "$tree"
old=$(git rev-parse "$tree:net-firewall/patronus/patronus-0.2.0_p20261226.ebuild")
blob=$(printf '# frozen\n' | git hash-object -w --stdin)
git update-index --cacheinfo "100644,$blob,net-firewall/patronus/patronus-0.2.0_p20261226.ebuild"
. ci/overlay-aliases-index.sh
overlay_add_aliases 0.2.0 2>/dev/null || fail "the gate refused a complete overlay"
[ "$(git ls-files -s -- net-firewall/patronus/patronus-0.2.0_p20261226.ebuild | awk '{print $2}')" = "$blob" ] || fail "an existing alias was rewritten"
[ "$blob" != "$old" ] || fail "test setup"
# the gate: a day without alias refuses the publication
git update-index --force-remove net-firewall/patronus/patronus-0.2.0_p20261231.ebuild
out=$(git ls-files -- net-firewall/patronus/ | sed 's|.*/||' | python3 -I ci/overlay-aliases.py check 2>&1) && fail "the gate accepted an overlay without the alias of 20261231"
grep -q 20261231 <<<"$out" || fail "the gate did not name the missing day: $out"
# tomorrow rolls: one day later the same tree still passes after the generator ran, and a stale overlay (no alias for tomorrow) does not
git read-tree "$tree"
OVERLAY_ALIAS_TODAY=20270106 python3 -I ci/overlay-aliases.py check < <(git ls-files -- net-firewall/patronus/ | sed 's|.*/||') >/dev/null 2>&1 && fail "the gate accepted an overlay that has no alias for tomorrow"
# hole B: a published build that is PRUNED becomes an alias, never disappears (2026-12-27). Seeded builds of ci/published-builds.txt are in the tree as aliases.
git read-tree "$tree"
names=$(git ls-tree --name-only "$tree:net-firewall/patronus/")
while read -r b; do
  case "$b" in ''|'#'*) continue ;; esac
  grep -qx "patronus-$b.ebuild" <<<"$names" || fail "the pruned build $b has no alias"
  git show "$tree:net-firewall/patronus/patronus-$b.ebuild" | grep '^# IMAGE-BUILD ALIAS' >/dev/null || fail "$b is not an alias"
done < ci/published-builds.txt
# the real prune: five real builds, KEEP=3 -> the two oldest turn into aliases, the Manifest keepset is the newest 3, a second prune changes nothing
real=$(sed 's/^PATRONUS_PAYLOAD_PUBLISHED=""/PATRONUS_PAYLOAD_PUBLISHED="1"/' gentoo/live-iso/project/image/patronus-image.ebuild | git hash-object -w --stdin)
for st in 202701010001 202701020001 202701030001 202701040001 202701050001; do git update-index --add --cacheinfo "100644,$real,net-firewall/patronus/patronus-0.2.0_p$st.ebuild"; done
overlay_prune_builds net-firewall/patronus 3
[ "$(sed 's|.*_p||;s|\.ebuild||' <<<"$keepset" | tr '\n' ' ')" = "202701050001 202701040001 202701030001 " ] || fail "the kept builds are not the newest 3: $keepset"
for st in 202701010001 202701020001; do
  git cat-file -p ":net-firewall/patronus/patronus-0.2.0_p$st.ebuild" | grep '^# IMAGE-BUILD ALIAS' >/dev/null || fail "the pruned build $st did not become an alias"
  git cat-file -p ":net-firewall/patronus/patronus-0.2.0_p$st.ebuild" | grep '^pkg_pretend() {' >/dev/null || fail "the alias of $st does not refuse an install"
done
git cat-file -p ":net-firewall/patronus/patronus-0.2.0_p202701050001.ebuild" | grep '^# IMAGE-BUILD ALIAS' >/dev/null && fail "the newest build became an alias"
before=$(git write-tree)
overlay_prune_builds net-firewall/patronus 3
[ "$before" = "$(git write-tree)" ] || fail "a second prune changed the tree (aliases must not be counted or pruned again)"
# the gate names a build that vanished from the published list
git update-index --force-remove net-firewall/patronus/patronus-0.2.0_p$(grep -v '^#' ci/published-builds.txt | head -1 | sed 's/.*_p//').ebuild
out=$(git ls-files -- net-firewall/patronus/ | sed 's|.*/||' | python3 -I ci/overlay-aliases.py check 2>&1) && fail "the gate accepted an overlay that lost a published build"
grep -q "$(grep -v '^#' ci/published-builds.txt | head -1)" <<<"$out" || fail "the gate did not name the lost build: $out"
echo "PASS overlay-aliases"
