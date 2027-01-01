# SPDX-License-Identifier: MIT
import json
import re
import ssl
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from ansible.module_utils.basic import AnsibleModule, env_fallback


ROUTES = {
    "firewall_rule": ("firewall/rules", None, None),
    "nat_rule": ("firewall/nat", None, None),
    "interface": ("interfaces/vlans", "interfaces", "vlans"),
    "gateway_group": ("routing/groups", "routing", "groups"),
}
REQUIRED = {
    "firewall_rule": ["interface", "action"],
    "nat_rule": ["interface", "nat_type", "translation_address"],
    "interface": ["parent", "vlan_id"],
    "gateway_group": ["members"],
}


def arguments(kind):
    spec = dict(
        api_url=dict(required=True, fallback=(env_fallback, ["PATRONUS_API_URL"])),
        token=dict(required=True, no_log=True, fallback=(env_fallback, ["PATRONUS_API_TOKEN"])),
        ca_path=dict(type="path", fallback=(env_fallback, ["PATRONUS_CA_PATH"])),
        name=dict(required=True),
        state=dict(default="present", choices=["present", "absent"]),
        description=dict(default=""),
    )
    if kind != "gateway_group":
        spec["enabled"] = dict(type="bool", default=True)
    if kind == "gateway_group":
        spec.update(members=dict(), trigger=dict(default="down", choices=["down", "loss", "latency", "loss_latency"]))
    elif kind == "interface":
        spec.update(parent=dict(), vlan_id=dict(type="int"),
                    protocol=dict(default="802.1q", choices=["802.1q", "802.1ad"]))
    else:
        spec.update(interface=dict(), source_address=dict(default="any"), dest_address=dict(default="any"),
                    dest_port=dict(default="any"), protocol=dict(default="any", choices=["any", "tcp", "udp", "icmp"]))
        if kind == "firewall_rule":
            spec.update(action=dict(choices=["allow", "deny", "reject"]), log=dict(type="bool", default=False),
                        chain=dict(default="input", choices=["input", "output", "forward"]),
                        direction=dict(default="inbound", choices=["inbound", "outbound", "any"]))
        else:
            spec.update(nat_type=dict(choices=["masquerade", "snat", "dnat"]), translation_address=dict())
    return dict(argument_spec=spec, required_if=[("state", "present", REQUIRED[kind])], supports_check_mode=True)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Client:
    def __init__(self, params):
        url = urlsplit(params["api_url"])
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.path.strip("/") or url.query or url.fragment):
            raise ValueError("api_url must be an HTTPS origin without credentials or a path")
        self.base = "https://" + url.netloc + "/api/"
        self.token = params["token"]
        context = ssl.create_default_context(cafile=params["ca_path"])
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=context))

    def request(self, method, path, body=None):
        headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}
        data = json.dumps(body).encode() if body is not None else None
        req = Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=60) as response:
                if method == "GET":
                    return json.load(response)
        except HTTPError as exc:
            reason = exc.reason
            if exc.code in (401, 403):
                reason = "authentication failed or access denied. Check the Patronus API token and operator scope"
            raise ValueError(f"{method} {path} returned HTTP {exc.code} ({reason})") from exc


def validate(kind, params):
    if params["state"] == "absent":
        return
    for key in REQUIRED[kind] + ["name"]:
        value = params[key]
        if isinstance(value, str) and (not value or value.strip() != value):
            raise ValueError(f"Invalid {key}")
    if kind == "interface" and not 1 <= params["vlan_id"] <= 4094:
        raise ValueError("vlan_id must be between 1 and 4094")
    if kind == "firewall_rule":
        direction = {"input": "inbound", "output": "outbound"}.get(params["chain"])
        if direction and params["direction"] != direction:
            raise ValueError(f"Expected {direction} direction for this chain")
    if kind == "nat_rule":
        if (params["nat_type"] == "masquerade") != (params["translation_address"] == "masquerade"):
            raise ValueError("Use the masquerade target only with nat_type masquerade")
    if kind == "gateway_group":
        order = []
        seen = set()
        for entry in params["members"].split(","):
            if not re.fullmatch(r"[^,:\s]+:[1-5]:([1-9][0-9]?|100)", entry):
                raise ValueError("Expected gateway:tier:weight with tier 1–5 and weight 1–100")
            gateway, tier, _ = entry.split(":")
            if gateway in seen:
                raise ValueError("Duplicate gateway")
            seen.add(gateway)
            order.append((tier, gateway))
        if order != sorted(order):
            raise ValueError("Sort members by tier then gateway name")


def desired(kind, params):
    keys = {"source_address": "source", "dest_address": "destination", "nat_type": "rule_type",
            "translation_address": "target", "dest_port": "external_port" if kind == "nat_rule" else "port"}
    body = {keys.get(k, k): v for k, v in params.items() if k not in ("api_url", "token", "ca_path", "state")}
    if kind == "nat_rule" and not body["description"]:
        body["description"] = body["name"]
    return body


def normalize(kind, row):
    row = row.copy()
    row["description"] = row.get("description") or ""
    if kind == "nat_rule":
        row["interface"] = row["interface_raw"]
        row["rule_type"] = row["rule_type"].lower()
    elif kind == "firewall_rule":
        action = row["action"].lower()
        row["action"] = {"accept": "allow", "drop": "deny"}.get(action, action)
        row["direction"] = {"in": "inbound", "out": "outbound"}.get(row["direction"], row["direction"])
    elif kind == "gateway_group":
        row["members"] = ",".join("{gateway}:{tier}:{weight}".format(**m) for m in row["members"])
    return row


def reconcile(module, kind, client):
    route, overview, collection = ROUTES[kind]
    params = module.params
    name = params["name"]
    if not name.strip() or name != name.strip() or name in (".", "..") or "/" in name:
        raise ValueError("Invalid resource name")
    validate(kind, params)
    rows = client.request("GET", overview or route)
    if collection:
        rows = rows[collection]
    matches = [r for r in rows if r["name"] == name]
    if len(matches) > 1:
        raise ValueError(f"Multiple {kind} entries named {name}. Resolve duplicate names first")
    row = matches[0] if matches else None
    if row and not overview and row["origin"] != "user":
        raise ValueError("Only user rules can be managed")
    fields = desired(kind, params)
    current = normalize(kind, row) if row else {}
    before = {key: current[key] for key in fields} if row else {}
    after = fields if params["state"] == "present" else {}
    changed = before != after
    result = dict(changed=changed)
    if module._diff:
        result["diff"] = dict(before=before, after=after)
    if changed and not module.check_mode:
        if row:
            identifier = name if overview else str(int(row["id"]))
            item = route + "/" + quote(identifier, safe="")
        if not after:
            client.request("DELETE", item)
        elif not row or kind == "interface":
            client.request("POST", route, after)
        else:
            # PUT replaces the rule. Retain match criteria outside this module's spec.
            body = after.copy()
            if not overview:
                extra = ("reflection", "external_address") if kind == "nat_rule" else (
                    "interface_out", "schedule", "ip_version", "icmp_type", "gateway")
                body.update({k: row[k] for k in extra if row.get(k) not in (None, "", "any")})
            client.request("PUT", item, body)
    return result


def run(kind):
    module = AnsibleModule(**arguments(kind))
    try:
        result = reconcile(module, kind, Client(module.params))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        module.fail_json(msg=f"Patronus {kind}: {exc}")
    module.exit_json(**result)
