terraform {
  required_providers {
    patronus = {
      source = "patronus/patronus"
    }
  }
}

provider "patronus" {}

resource "patronus_interface" "lab" {
  name        = "tf101"
  parent      = "lab0"
  vlan_id     = 101
  description = "Lab VLAN"
}

resource "patronus_firewall_rule" "lab" {
  name        = "tf-filter"
  interface   = patronus_interface.lab.name
  description = "Block test port"
  action      = "deny"
  protocol    = "tcp"
  dest_port   = "8080"
}

data "patronus_firewall_rule" "lab" {
  name       = patronus_firewall_rule.lab.name
  depends_on = [patronus_firewall_rule.lab]
}

output "observed_description" {
  value = data.patronus_firewall_rule.lab.description
}

resource "patronus_nat_rule" "lab" {
  name                = "tf-nat"
  interface           = "lab0"
  description         = "Lab outbound"
  nat_type            = "masquerade"
  source_address      = "192.0.2.0/24"
  translation_address = "masquerade"
}

resource "patronus_gateway_group" "lab" {
  name        = "tfgroup"
  description = "Lab upstream"
  members     = "labgw:1:1"
}
