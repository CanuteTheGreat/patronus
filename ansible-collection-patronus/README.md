# Patronus firewall collection

Run modules on the controller with Python 3 and an operator API key. They use
the HTTPS API of patronus-web. They manage stored configuration and do not
invoke a separate firewall apply or restart networking.

From this directory, install the collection and preview the example.

```bash
ansible-galaxy collection build
ansible-galaxy collection install patronus-firewall-0.1.0.tar.gz --force
export PATRONUS_API_URL=https://router.example.org
export PATRONUS_CA_PATH=/path/to/trusted-ca.pem  # omit for system trust
read -rs -p 'Operator API token: ' PATRONUS_API_TOKEN
export PATRONUS_API_TOKEN
ansible-playbook -i localhost, playbooks/example.yml --check --diff
```

Adapt the lab names and addresses first. The example assumes a parent device
`lab0` and an existing gateway `labgw`. Remove `--check` to write changes.
Use `-e resource_state=absent` to remove the example objects. The key is
sent as a bearer token. TLS verification is mandatory and redirects are refused.
The equivalent task arguments are `api_url`, `token` (secret) and `ca_path`.

## Resources

Each module manages one object by unique `name`. Existing objects with the
same name are updated, including default values for omitted managed fields.
Duplicate names and non-user rules are refused. For deletion, supply just
`name` and `state: absent` plus connection settings. All accept `description`
(default empty, or the rule name for NAT). All except groups accept `enabled`
(default true). Check mode reads current state and diff shows managed fields.

| Module | Required for present | Options |
| --- | --- | --- |
| patronus.firewall.firewall_rule | interface, action (allow, deny, reject) | log (false), chain (input, output, forward), direction (inbound, outbound, any) |
| patronus.firewall.nat_rule | interface, nat_type (masquerade, snat, dnat), translation_address | Use masquerade as its own target or an address for SNAT/DNAT |
| patronus.firewall.interface | parent, vlan_id (1–4094) | VLAN only, protocol defaults to 802.1q or use 802.1ad |
| patronus.firewall.gateway_group | members | trigger defaults to down or use loss, latency, loss_latency |

Both rule modules accept `protocol` (any, tcp, udp, icmp), `source_address`,
`dest_address` and `dest_port`, all defaulting to any. Use inbound for input
(the default) and outbound for output. Supply members as comma-separated
`gateway:tier:weight` entries sorted by tier then gateway, e.g. `wan:1:1,backup:2:1`.

When migrating from file-based tasks, remove config_path. Use dest_port
instead of dest_ports, and put the translated port in the DNAT target
(address:port). Source port lists have no equivalent in this module.

## API and tests

Under `/api`, both `firewall/rules` and `firewall/nat` support GET and POST,
with PUT and DELETE on the numeric ID. GET `interfaces` lists VLANs, POST
`interfaces/vlans` upserts and DELETE `interfaces/vlans/{name}` removes.
GET `routing` lists groups, POST `routing/groups` creates and PUT or DELETE
`routing/groups/{name}` updates or removes.

Run `python -m unittest discover -v tests` with ansible-core installed.
`tests/lifecycle.sh` is for a disposable network-isolated Linux container
only. Mount the checkout at /work with an Ansible venv at /work/venv and
a debug patronus-web built with multiwan,vlan,tls-rustls. It needs NET_ADMIN
in its own network namespace, iproute2, curl, openssl and sqlite3.
