#!/usr/bin/python
# SPDX-License-Identifier: MIT
DOCUMENTATION = r"""
module: gateway_group
short_description: Manage a gateway group through patronus-web
description: Create, update or delete a gateway group by unique name.
author: Patronus Team
extends_documentation_fragment: patronus.firewall.common
options:
  members:
    description: Comma-separated gateway:tier:weight entries sorted by tier then name. Required for present.
    type: str
  trigger:
    description: Condition for gateway failover.
    type: str
    choices: [down, loss, latency, loss_latency]
    default: down
"""

from ansible_collections.patronus.firewall.plugins.module_utils.patronus import run


if __name__ == "__main__":
    run("gateway_group")
