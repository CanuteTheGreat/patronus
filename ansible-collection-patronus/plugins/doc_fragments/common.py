# SPDX-License-Identifier: MIT
class ModuleDocFragment:
    DOCUMENTATION = r"""
options:
  api_url:
    description: HTTPS origin of patronus-web. Defaults to E(PATRONUS_API_URL).
    type: str
    required: true
  token:
    description: Operator bearer key. Defaults to E(PATRONUS_API_TOKEN).
    type: str
    required: true
  ca_path:
    description: Trusted CA bundle. Defaults to E(PATRONUS_CA_PATH) or system trust.
    type: path
  name:
    description: Unique resource name.
    type: str
    required: true
  state:
    description: Whether the named object should exist.
    type: str
    choices: [present, absent]
    default: present
  description:
    description: Notes for this object. Empty NAT notes use the rule name.
    type: str
    default: ''
attributes:
  check_mode:
    support: full
  diff_mode:
    support: full
"""
