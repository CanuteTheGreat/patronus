#!/usr/bin/python
# SPDX-License-Identifier: MIT
DOCUMENTATION = r"""
module: interface
short_description: Manage a VLAN interface through patronus-web
description: Create, update or delete a VLAN interface by unique name.
author: Patronus Team
extends_documentation_fragment: patronus.firewall.common
options:
  enabled:
    description: Enable this object.
    type: bool
    default: true
  parent:
    description: Parent device. Required for present.
    type: str
  vlan_id:
    description: VLAN tag from 1 to 4094. Required for present.
    type: int
  protocol:
    description: VLAN encapsulation.
    type: str
    default: 802.1q
    choices: [802.1q, 802.1ad]
"""

from ansible_collections.patronus.firewall.plugins.module_utils.patronus import run


if __name__ == "__main__":
    run("interface")
