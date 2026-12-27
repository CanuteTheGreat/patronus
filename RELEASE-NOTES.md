# Release notes for the next release

The weekly release job (`ci/release-job.py`, Tuesday morning Pacific) reads this file. Add one plain line under
"Next" for a change a user will notice; start the line with `minor:` when it is a bigger feature (that makes the next
release a minor one, 0.x -> 0.x+1). Commits can say the same with a `Release: minor` trailer (or a `feat:` subject), and
`Release: none` marks a commit that changes nothing a user sees. Lines you add are listed in the release's changelog
and are not repeated in the release after it.

## Next

- A router whose installed build was pruned from the overlay (updated on the daily track, later moved to stable or testing) now keeps a visible ebuild of it: a plain `emerge -avuUND @world` no longer stops with "masked or don't exist: net-firewall/patronus".
- Images built from 2026-12-24 to the morning of 2026-12-26: if `emerge -avuUND @world` stops with "masked or don't exist: net-firewall/patronus", run `rm -f /etc/portage/package.mask/patronus-channel-prerelease` and then `emerge --sync && emerge -avuUND --with-bdeps=y @world` once (an old Patronus command-line tool wrote that list; the update brings the fixed one).
