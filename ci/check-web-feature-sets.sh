#!/bin/bash
# Cheap guard (light tier, every branch): patronus-web must compile for the reduced feature sets that real builds use.
# Why: the Gentoo build (USE without wifi-ap) and the embedded router tier build patronus-web with --no-default-features and
# a USE-selected list; they only run when gentoo/ or the Dockerfile changes, so a `#[cfg(feature = "segmentation")]` block
# calling a `wifi-ap` method reached main unseen (7e03f793, Gentoo Docker Build E0599 wifi_stations).
# `cargo check` of the lib+bins only (no tests, no codegen): a few minutes of metadata work, not a build.
set -u
cd "$(dirname "$0")/.."
DEF=$(sed -n 's/^default = \[\(.*\)\]/\1/p' crates/patronus-web/Cargo.toml | head -1 | tr -d '" ')
[ -n "$DEF" ] || { echo "cannot read default features of patronus-web"; exit 2; }
NOWIFI=$(tr ',' '\n' <<<"$DEF" | grep -vx 'wifi-ap' | paste -sd,)
rc=0
chk() {
  local name=$1; shift
  echo "::group::patronus-web feature set: $name"
  if cargo check -p patronus-web --lib --bins --no-default-features --features "$1"; then echo "ok: $name"
  else echo "::error::patronus-web does not compile with features: $1 ($name)"; rc=1; fi
  echo "::endgroup::"
}
chk "default without wifi-ap (Gentoo USE=-wifi-ap)" "$NOWIFI"
chk "segmentation without wifi-ap" "segmentation,tls-rustls"
chk "embedded router tier" "dhcp,dns,tls-openssl"
chk "embedded router tier + certs" "dhcp,dns,tls-openssl,certs"
chk "embedded router tier + ui-v2" "dhcp,dns,tls-openssl,ui-v2"
exit $rc
