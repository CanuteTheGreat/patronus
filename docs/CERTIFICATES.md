# Certificates and Let's Encrypt

One page (`/certificates`, System menu), one API (`/api/certs/...`) and one CLI
(`patronus cert ...`) cover: your own certificate authorities, issuing,
signing requests, import and export, revocation with a CRL, expiry warnings,
and public certificates from Let's Encrypt (or any ACME authority) that renew
themselves. A certificate is then "used for" the web UI, the OpenVPN server,
the IPsec road-warrior server or a reverse-proxy site.

## The common job: a certificate for the web UI

On `/certificates`, the first box asks for a name and where the certificate
comes from:

* **Let's Encrypt, port 80 proof**: the authority connects to the router on
  port 80. Patronus opens WAN port 80 only while the order is pending
  (`acme.http01_open`, a firewall rule that is removed when the order ends,
  also on failure) and the plain-HTTP listener answers
  `/.well-known/acme-challenge/<token>` from files the order wrote. Everything
  else on port 80 still only redirects to HTTPS.
* **Let's Encrypt, DNS proof**: a temporary `_acme-challenge` TXT record is
  created through a DNS provider, waited for, checked by the authority and
  removed. Needed for wildcards and for routers that are not reachable from the
  internet.
* **Your own CA**: a root "Patronus CA" is created when none exists and a server
  certificate is issued from it. Install the CA certificate on the devices that
  should trust it.

The result is put in use for the web UI: `web.tls_cert` / `web.tls_key` are set
the same way as on the System page, and a watcher in the web service (every
`PATRONUS_TLS_WATCH_SECS`, default 10 s, or at once when Patronus itself changes
it) reloads the listener without a restart. Clearing the use falls back to the
self-signed certificate.

## Where things live

Everything is under `$PATRONUS_PKI_DIR` (default `/var/lib/patronus/pki`),
directories 0700 and key files 0600, owned by the service user:

    cas/<id>/    ca.crt ca.key chain.pem index.txt serial crlnumber crl.pem
    certs/<id>/  cert.pem key.pem chain.pem fullchain.pem haproxy.pem
    csrs/<id>/   request and key (kept until the signed certificate is stored)
    acme/        account-<id>.pem, challenges/<token>, secrets/<provider>

The configuration store only holds metadata (names, ids, expiry, uses). Private
keys, DNS provider tokens and the ZeroSSL EAB key never appear in logs or API
responses; they leave the router only through an administrator's explicit
export (`format=key|bundle|p12`), which is written to the audit log.
These tables are bookkeeping, not configuration: a configuration export or a
GitOps sync does not carry keys.

## Why the openssl command line

The certificate manager runs `openssl` (req, x509, ca, crl, pkcs12, dgst)
instead of linking a Rust crypto crate:

* OpenVPN and IPsec already build their PKI with `openssl`; one tool means one
  behaviour, and managed CAs plug into them without conversion.
* `openssl ca` provides the index database, serial numbers and CRLs that a
  revocation feature needs. Re-implementing them would be new, unreviewed
  security code.
* `ring`/`aws-lc` do not build on the MIPS router targets.
* Passwords go to `openssl` through environment variables, never through the
  command line, so they do not show in `ps`.
* HTTP to the ACME server and the DNS providers uses `curl` (as `ddns.rs`
  does), with the request on stdin so tokens stay out of `ps`.

When a program is missing the operation fails with a normal service error that
names it; nothing else is affected. ECDSA P-256 signing of the ACME JWS is
done with `openssl dgst -sign` and the DER signature converted to the JWS
`r||s` form in Rust.

## Own CAs and certificates

Create a root or intermediate CA (EC P-256/P-384 or RSA 2048/3072/4096, any
lifetime), issue server, client or dual-use certificates with DNS/IP SANs, make
a CSR (the key stays on the router) and later store the signed certificate, or
sign somebody's CSR with an own CA. Import accepts PEM (certificate, key,
chain) and PKCS#12; the key must match the certificate and a CA certificate
becomes a CA (it can sign only if its key is included). Export gives PEM,
chain, full chain, key, bundle or PKCS#12 with a password of 8+ characters.

Revoking a certificate updates the CA's CRL, which is published at
`/api/certs/cas/<id>/crl.pem` and `crl.der` (and `ca.crt`) without a login so
that clients can fetch it. Set `certs.crl_base_url` (Settings) to have that
address written into new certificates as their CRL distribution point.

## Expiry

Each certificate shows `ok`, `warning` (inside `certs.warn_days`, default 30),
`critical` (7 days or less), `expired` or `revoked`. A background task (every 5
minutes, `PATRONUS_CERTS_TICK_SECS`) records one event per step into the system
event log (`cert_expiring`, `cert_expired`) and hands it to the notification
mechanism of System > Notifications. If no channel is configured nothing is
sent anywhere. ACME events: `acme_issued`, `acme_renewed`, `acme_failed`.
Other events: `ca_created`, `cert_revoked`, `web_cert_reloaded`.

## Use for

| target | what happens |
|---|---|
| web | `web.tls_cert`/`web.tls_key` are set; the listener reloads on its own |
| revproxy:`<frontend>` | the frontend gets the certificate (haproxy PEM, key included) and HAProxy is reloaded |
| openvpn | the CA signs the server and client certificates; changing the CA invalidates existing client profiles (the page says so first) |
| ipsec | a CA signs server and user certificates, or a single (for example ACME) certificate becomes the server certificate of every road-warrior profile; strongSwan reloads credentials |

## Let's Encrypt / ACME (RFC 8555)

The client is implemented in `patronus-network/src/acme.rs`: account key
(ES256), registration (optionally with external account binding for ZeroSSL),
order, challenge, finalize, certificate download, `badNonce` retry. The
directory is a setting: `letsencrypt` (default), `letsencrypt-staging`,
`zerossl` or any https URL; `acme.ca_file` adds a CA bundle for a private
authority such as Pebble.

DNS-01 providers sit behind one small trait (`acme_dns.rs`): Cloudflare,
DigitalOcean, GoDaddy, Amazon Route 53 (SigV4), Google Cloud DNS (service
account) and RFC 2136 (`nsupdate`, needs the `nsupdate` program). The provider's
secret is stored as a 0600 file and is never returned by the API. Their request
shapes are unit-tested against fakes; the Cloudflare one is also exercised by the
netlab lane against a mock API.

Renewal: a certificate with auto-renew is renewed when 30 days (`acme.renew_days`)
or fewer are left. Each certificate gets a random start time within
`acme.jitter_secs` (default 6 h) so a fleet does not renew at the same minute;
failures are retried after 1, 2, 4, 8, then every 12 hours, the last error
stays visible on the page, and `acme_failed` is recorded. A renewal replaces the
files in place, then redeploys: the web listener reloads, OpenVPN/IPsec are
re-applied and HAProxy is reloaded for everything that uses the certificate.

## Proof

* `test:patronus-network` certmgr and acme tests (a fake ACME server verifies
  JWS signatures, nonces and challenge answers and signs with a real CA).
* `ci/netlab/lane-y-acme.sh` runs Pebble (a test ACME server) with its challenge
  test server and a Cloudflare API mock: HTTP-01 issue, DNS-01 issue through the
  Cloudflare provider, and a renewal that changes the certificate served by the
  web UI listener (checked with `openssl s_client`), with the `acme_renewed`
  event.
