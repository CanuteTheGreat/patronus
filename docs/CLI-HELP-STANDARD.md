# The help standard of `patronus`

What `patronus --help` and every command below it must look like, and how to add a command
without breaking it. CI runs `cargo test -p patronus-cli help_standard` (module
`crates/patronus-cli/src/help_tests.rs`).

## Rules

- Top level: commands under the headings of `help::GROUPS` (Internet and network, Firewall,
  VPN, Wi-Fi, Users and security, Updates and backup, This router, Automation), most used
  heading first, one line per command that starts with a verb, then a "Start here" block with
  three to five real examples at the end.
- Every command has a one-line text (at most 58 characters, no "Manage X", no internal
  names) and an example. `-h` shows the one line, `--help` also the long explanation.
- Options that are the same everywhere (`--config`, `--db`, `--verbose`) are in their own
  block "Common options".
- A command that needs arguments or a subcommand and gets none shows its help and exits 2.
- A typing mistake gives: what happened, "Did you mean: ...", what to do. No parser dump.
- Help is at most 80 columns and readable without colour (`NO_COLOR` is respected).
- A name that moved stays as a hidden alias with the same output and exit code. The command
  list of the last published build is `tests/golden/cli-compat.txt`; the test fails when one of
  its commands or options is gone.

## Adding a command

1. Add `src/areas/<name>.rs` as before (build.rs registers it).
2. In that file add `pub const HELP: &[crate::help::H] = &[...]` with one entry per command
   path: `H("path", GROUP (top level only, else ""), "One line starting with a verb",
   "patronus path --example")`. The group of a command that init scripts or other programs run
   is `help::SERVICES`, of an old name `help::OLD`, of a prototype sample `help::SAMPLES` (these
   are hidden and listed by `patronus services`).
3. Give every option and argument a `///` text.
4. `cargo test -p patronus-cli help_standard` and, when the command tree changed,
   `UPDATE_GOLDEN=1 cargo test -p patronus-cli surface` and
   `UPDATE_GOLDEN=1 cargo test -p patronus-cli help_standard_completions`.

Where texts come from: the `HELP` table sets the one-line text; the doc comment of the
command stays as the long text of `--help`.
