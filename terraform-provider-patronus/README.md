# Patronus Terraform provider

This provider manages configuration through patronus-web over HTTPS. It needs
an **operator** API key. A read-only key cannot apply changes. Create the key
in the appliance's API key settings and supply it as a secret. The provider
sends the key as an Authorization bearer token and verifies the server certificate.

## Run from source

From this directory, with Go and Terraform installed, run

```sh
mkdir -p "$PWD/bin"
go test ./...
go build -o "$PWD/bin/terraform-provider-patronus" .
export TF_CLI_CONFIG_FILE="$PWD/dev.tfrc"
cat >"$TF_CLI_CONFIG_FILE" <<EOF2
provider_installation {
  dev_overrides {
    "patronus/patronus" = "$PWD/bin"
  }
}
EOF2
export PATRONUS_API_URL=https://router.example.org:8443
read -rs PATRONUS_API_TOKEN
export PATRONUS_API_TOKEN
cd examples
terraform plan
terraform apply
terraform plan -detailed-exitcode
```

Use the appliance origin without an API suffix. For a private CA on Linux,
set SSL_CERT_FILE to its PEM bundle. The provider block also accepts api_url
and sensitive api_token. Keep secrets out of configuration and version control.
The local override runs the development binary directly, so skip registry
initialization. The example needs VLAN and multiwan support, a parent device
called lab0 and an existing gateway called labgw. Change these to match your
lab. Apply changes live, including firewall policy, only with recovery access.

## Objects and import

| Terraform resource | API under /api | Import ID |
|---|---|---|
| patronus_firewall_rule | GET/POST firewall/rules, GET/PUT/DELETE firewall/rules/{id} | numeric rule ID |
| patronus_nat_rule | GET/POST firewall/nat, GET/PUT/DELETE firewall/nat/{id} | numeric NAT ID |
| patronus_interface | GET interfaces, POST interfaces/vlans for create and update, DELETE interfaces/vlans/{name} | VLAN name |
| patronus_gateway_group | GET routing, POST routing/groups, PUT/DELETE routing/groups/{name} | group name |

For example, with matching declarations in the working directory, run

```sh
terraform import patronus_firewall_rule.lab 17
terraform import patronus_nat_rule.lab 23
terraform import patronus_interface.lab tf101
terraform import patronus_gateway_group.lab tfgroup
terraform plan
```

* The firewall data source reads exactly one rule by name. Missing and duplicate
  names fail. Resources track numeric IDs even when rule names change.
* Use allow, deny or reject. The default chain is input with direction inbound.
  Use outbound for output. Forward also accepts any direction. Addresses, protocol
  and destination port default to any. Use canonical appliance port strings.
* For nat_type use masquerade, snat or dnat. Set translation_address to
  masquerade, an SNAT address or the DNAT target including any translated port
  (for example 192.0.2.8:22). dest_port is the external port.
* Interfaces own VLAN definitions only. Supply parent and vlan_id (1 to 4094).
  Name changes replace the VLAN. Ownership excludes physical devices and IP settings.
* Group members use comma-separated gateway:tier:weight triples in tier then gateway name
  order, for example primary:1:1,backup:2:1. Triggers are down, loss, latency
  and loss_latency. Renaming a group replaces it.
* Unsupported arguments such as source_port, translation_port and config_path
  fail during planning. There is no local YAML mode. Back up legacy state and
  import existing objects by their appliance IDs. Review the plan before applying,
  especially for imported objects with advanced options outside this schema.

## Real lifecycle test

Run tests/lifecycle.sh **only in a disposable Docker container** with network
mode none and NET_ADMIN in its private namespace. It starts a fresh HTTPS
server, creates a test gateway and checks SQLite after Terraform operations.
The container must have Bash, iproute2, nftables, curl, OpenSSL, Python 3,
SQLite and the web binary's runtime libraries. Mount the checkout read-only
at /work with Terraform at /work/terraform, the provider at
/work/bin/terraform-provider-patronus and patronus-web built with vlan,
multiwan and tls-rustls at /work/target/debug/patronus-web. For example, from
the repository root with a suitable Gentoo test image in TEST_IMAGE, run

```sh
docker run --rm --network none --cap-add NET_ADMIN -v "$PWD:/work:ro" \
  "$TEST_IMAGE" bash /work/terraform-provider-patronus/tests/lifecycle.sh
```
