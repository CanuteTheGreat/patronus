#!/usr/bin/python
# SPDX-License-Identifier: MIT
DOCUMENTATION = r"""
module: nat_rule
short_description: Manage a NAT rule through patronus-web
description: Create, update or delete a NAT rule by unique name.
author: Patronus Team
extends_documentation_fragment: patronus.firewall.common
options:
  enabled:
    description: Enable this object.
    type: bool
    default: true
  interface:
    description: Interface token or device name. Required for present.
    type: str
  protocol:
    description: Protocol to match.
    type: str
    choices: [any, tcp, udp, icmp]
    default: any
  source_address:
    description: Source address or subnet.
    type: str
    default: any
  dest_address:
    description: Destination address or subnet.
    type: str
    default: any
  dest_port:
    description: Destination port or external NAT port.
    type: str
    default: any
  nat_type:
    description: Translation mode. Required for present.
    type: str
    choices: [masquerade, snat, dnat]
  translation_address:
    description: Translation target or masquerade. Required for present.
    type: str
"""

from ansible_collections.patronus.firewall.plugins.module_utils.patronus import run


if __name__ == "__main__":
    run("nat_rule")
