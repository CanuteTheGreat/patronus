# Release notes for the next release

The weekly release job (`ci/release-job.py`, Tuesday morning Pacific) reads this file. Add one plain line under
"Next" for a change a user will notice; start the line with `minor:` when it is a bigger feature (that makes the next
release a minor one, 0.x -> 0.x+1). Commits can say the same with a `Release: minor` trailer (or a `feat:` subject), and
`Release: none` marks a commit that changes nothing a user sees. Lines you add are listed in the release's changelog
and are not repeated in the release after it.

## Next
