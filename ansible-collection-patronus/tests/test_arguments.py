import unittest

from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from plugins.module_utils.patronus import arguments


class ModuleArguments(unittest.TestCase):
    def test_specs(self):
        examples = {
            "firewall_rule": dict(interface="lab0", action="deny"),
            "nat_rule": dict(interface="lab0", nat_type="snat", translation_address="192.0.2.1"),
            "interface": dict(parent="lab0", vlan_id=101),
            "gateway_group": dict(members="labgw:1:1"),
        }
        for kind, fields in examples.items():
            with self.subTest(kind=kind):
                spec = arguments(kind)
                self.assertTrue(spec.pop("supports_check_mode"))
                self.assertTrue(spec["argument_spec"]["token"]["no_log"])
                validate = ArgumentSpecValidator(**spec).validate
                base = dict(name="lab", api_url="https://localhost", token="secret")
                self.assertFalse(validate(dict(base, **fields)).error_messages)
                self.assertFalse(validate(dict(base, state="absent")).error_messages)
                for key in fields:
                    partial = fields.copy()
                    del partial[key]
                    self.assertTrue(validate(dict(base, **partial)).error_messages)
                self.assertTrue(validate(dict(fields, state="absent", token="secret", api_url="https://localhost")).error_messages)
                for bad in (dict(state="bad"), dict(config_path="obsolete")):
                    self.assertTrue(validate({**base, **fields, **bad}).error_messages)

    def test_invalid_values(self):
        from plugins.module_utils.patronus import validate
        cases = [
            ("interface", dict(parent="lab0", vlan_id=4095)),
            ("gateway_group", dict(members="lab:1:1,lab:2:1")),
            ("gateway_group", dict(members="lab:9:1")),
            ("firewall_rule", dict(interface="lab0", action="deny", chain="input", direction="outbound")),
            ("nat_rule", dict(interface="lab0", nat_type="snat", translation_address="masquerade")),
        ]
        for kind, params in cases:
            with self.subTest(kind=kind, params=params), self.assertRaises(ValueError):
                validate(kind, dict(params, name="lab", state="present"))
