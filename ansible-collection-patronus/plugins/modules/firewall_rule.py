#!/usr/bin/python
# SPDX-License-Identifier: MIT
DOCUMENTATION = r"""
module: firewall_rule
short_description: Manage a firewall rule through patronus-web
description: Create, update or delete a firewall rule by unique name.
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
  action:
    description: Packet disposition. Required for present.
    type: str
    choices: [allow, deny, reject]
  chain:
    description: Filter chain.
    type: str
    default: input
    choices: [input, output, forward]
  direction:
    description: Traffic direction.
    type: str
    default: inbound
    choices: [inbound, outbound, any]
  log:
    description: Log matching packets.
    type: bool
    default: false
"""

from ansible_collections.patronus.firewall.plugins.module_utils.patronus import run


if __name__ == "__main__":
    run("firewall_rule")
