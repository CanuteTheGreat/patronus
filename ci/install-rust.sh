#!/usr/bin/env bash
# Install the Rust toolchain pinned in rust-toolchain.toml (the ONE place the version lives).
# Replaces `dtolnay/rust-toolchain@stable`, which floats and broke every branch when 1.101.0 shipped (2026-12-24).
# Usage: bash ci/install-rust.sh [extra-target ...]   (extra targets may also come from $RUST_TARGETS, comma separated)
# Components come from the toml; targets are per job so a job only downloads the std it needs.
# Bump = edit `channel` in rust-toolchain.toml (the daily rust-bump job does it after fixing the lints).
set -euo pipefail
cd "$(dirname "$0")/.."
f=rust-toolchain.toml
channel=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' "$f" | head -n1)
components=$(sed -n 's/^components *= *\[\(.*\)\].*/\1/p' "$f" | tr -d '" ')
[ -n "$channel" ] || { echo "install-rust: no channel in $f" >&2; exit 1; }
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v rustup >/dev/null 2>&1; then
  # curl's own --retry skips "Could not resolve host" (exit 6), which is what failed lint 2026-12-31 (resolver blip on the runner):
  # --retry-all-errors covers it, and the outer loop covers a blip longer than curl's backoff. Download first, then run, so a
  # half-sent script is never piped into sh.
  rustup_init=$(mktemp)
  ok=0
  for attempt in 1 2 3 4 5 6; do
    if curl --proto "=https" --tlsv1.2 -sSf --retry 3 --retry-all-errors --retry-delay 2 -o "$rustup_init" https://sh.rustup.rs; then ok=1; break; fi
    echo "install-rust: fetching sh.rustup.rs failed (attempt $attempt/6), retrying" >&2
    sleep $((attempt * 5))
  done
  [ "$ok" = 1 ] || { echo "install-rust: sh.rustup.rs unreachable after 6 attempts" >&2; exit 1; }
  sh "$rustup_init" -y --default-toolchain none --profile minimal
  rm -f "$rustup_init"
fi
args=(--profile minimal --no-self-update)
for c in ${components//,/ }; do args+=(-c "$c"); done
for t in "$@" $(echo "${RUST_TARGETS:-}" | tr , " "); do args+=(-t "$t"); done
rustup toolchain install "$channel" "${args[@]}"
rustup default "$channel"
if [ -n "${GITHUB_PATH:-}" ]; then echo "$HOME/.cargo/bin" >> "$GITHUB_PATH"; fi
if [ -n "${GITHUB_ENV:-}" ]; then   # what the dtolnay action did: set only when the workflow has not chosen (never override its env:)
  [ -z "${CARGO_INCREMENTAL+set}" ] && echo CARGO_INCREMENTAL=0 >> "$GITHUB_ENV"
  [ -z "${CARGO_TERM_COLOR+set}" ] && echo CARGO_TERM_COLOR=always >> "$GITHUB_ENV"
fi
rustc --version; cargo --version
