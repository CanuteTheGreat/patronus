# Security policy

## Reporting a vulnerability

Please report security problems in Patronus privately by e-mail to **security@support.errant.solutions**. Do not open a public issue for a
vulnerability. If you want to encrypt your report, use the OpenPGP key published at
https://patronus.errant.solutions/signing-key.asc (fingerprint below).

Include what you found, the version or daily build (`/etc/os-release` `BUILD_ID`, or the ISO file name and date), and the
steps to reproduce it. You get an answer within 3 working days. We agree a disclosure date with you once a fix exists, and we
credit you in the release notes unless you prefer not to be named.

The contact is also in https://patronus.errant.solutions/.well-known/security.txt (RFC 9116).

## Threat model

The written threat model (assets, trust boundaries, STRIDE per boundary, the control and CI test behind each, residual risks) is
`docs/THREAT-MODEL.md` in this repository and is published at https://patronus.errant.solutions/docs/threat-model/. It is a first
written version by the maintainers, not an independent review; the independent review is an open item in that document.

## Supported versions

Patronus is pre-1.0. Only the newest build is supported: the rolling `daily` build from `main`, and, once tagged releases exist,
the newest release. Fixes land on `main` and ship in the next daily build. Older daily builds get no fixes: update or reinstall.

| Version | Supported |
| --- | --- |
| newest daily build (`main`) | yes |
| older daily builds | no |

## Verifying downloads

Every published file (ISO images (OpenRC and systemd), router sysupgrade and factory images, the `.sha256` checksum files, the CycloneDX SBOM `.cdx.json` and the test evidence) has a
detached OpenPGP signature (`.asc`) made with the Errant Solutions release key:

    Errant Solutions Release Signing <security@errant.solutions>
    ed25519, fingerprint 5439 3549 39B9 C055 2A68  E9BB E323 A6A3 AC0A 6506

The same public key is in this repository (`keys/release-signing.asc`), on https://patronus.errant.solutions/signing-key.asc,
and installed on Patronus systems by the package `sec-keys/openpgp-keys-errantsolutions` (`/usr/share/openpgp-keys/errantsolutions.asc`).

    gpg --import signing-key.asc
    gpg --verify FILE.asc FILE

Release tags (`vX.Y.Z`) are signed too (`git tag -v vX.Y.Z`). How to verify a tag, an ISO and a checksum file, and how the key is rotated or revoked: [docs/RELEASE-KEY.md](docs/RELEASE-KEY.md).

A file whose signature does not verify must not be used. The CI publish step signs every file and refuses to publish anything it
could not sign and verify; a stable release also needs a signed tag (`ci/verify-release-signatures.py`).

Router images (embedded tier) carry the signature inside the image: `patronus-flash` and the boot-time upgrade installer check
it with the key built into the running firmware and refuse an unsigned image or one with a bad signature, before anything is
written to flash.
