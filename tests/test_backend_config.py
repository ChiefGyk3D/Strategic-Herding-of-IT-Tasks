"""Configuration contract for optional local model backends and ordered nodes."""

import unittest

from test_config import GOOD

from shit import config
from shit.errors import ContractError


def local(extra=""):
    return config.parse(GOOD + extra)["local_model"]


class BackendConfig(unittest.TestCase):
    def test_legacy_defaults(self):
        section = local()
        self.assertEqual(section["backend"], "ollama")
        self.assertEqual(section["cold_load_timeout_seconds"], 0)
        self.assertEqual(section["ram_offload_timeout_seconds"], 0)
        self.assertIs(section["thinking_off"], False)
        self.assertEqual(section["unload_path"], "")
        self.assertEqual(section["nodes"], [])

    def test_nodes_preserve_order_and_only_explicit_overrides(self):
        section = local("""
backend = "llama-cpp"
model = "shared"
thinking_off = true
cold_load_timeout_seconds = 600
[[local_model.nodes]]
id = "PRIMARY_1"
[[local_model.nodes]]
id = "BACKUP"
backend = "llama-swap"
model = "other"
thinking_off = false
cold_load_timeout_seconds = 0
ram_offload_timeout_seconds = 120
timeout_seconds = 10
unload_path = "/api/models/unload/other"
""")
        first, second = section["nodes"]
        self.assertEqual(first, {"id": "PRIMARY_1"})
        self.assertEqual(second["backend"], "llama-swap")
        self.assertEqual(second["model"], "other")
        self.assertIs(second["thinking_off"], False)
        self.assertEqual(second["cold_load_timeout_seconds"], 0)
        self.assertEqual(second["ram_offload_timeout_seconds"], 120)
        self.assertEqual(second["timeout_seconds"], 10)
        self.assertEqual(second["unload_path"], "/api/models/unload/other")

    def test_each_node_can_supply_its_own_model(self):
        section = local('nodes = [{id="A", model="one"}, {id="B", model="two"}]')
        self.assertEqual(section["model"], "")
        with self.assertRaises(ContractError):
            local('nodes = [{id="A", model="one"}, {id="B"}]')

    def test_bad_nodes(self):
        for nodes in (
            "{}",
            '["A"]',
            "[{}]",
            "[{id=1}]",
            '[{id="lower"}]',
            '[{id="A-B"}]',
            '[{id="1A"}]',
            '[{id="' + "A" * 33 + '"}]',
            '[{id="A"}, {id="A"}]',
            "[" + ",".join(f'{{id="A{i}"}}' for i in range(17)) + "]",
        ):
            with self.subTest(nodes=nodes), self.assertRaises(ContractError):
                local(f'model = "shared"\nnodes = {nodes}')

    def test_node_keys_are_limited(self):
        for field in (
            'endpoint = ""',
            "allow_cleartext = true",
            "enabled = true",
            "nodes = []",
            "max_output_tokens = 256",
            'model = "bad name"',
            "timeout_seconds = 0",
        ):
            with self.subTest(field=field), self.assertRaises(ContractError):
                local(f'model = "shared"\n[[local_model.nodes]]\nid = "A"\n{field}')

    def test_invalid_backend_settings_rejected_at_both_levels(self):
        for field in (
            'backend = "unknown"',
            "backend = []",
            "thinking_off = 1",
            "cold_load_timeout_seconds = true",
            "ram_offload_timeout_seconds = -1",
            "cold_load_timeout_seconds = 3601",
            'unload_path = "/unload"',
            'unload_path = "/unload/shared"',
            'unload_path = "/api/models/unload/other"',
            'unload_path = "/api/models/unload/"',
            'unload_path = "/api/models/unload/shared?x"',
            'unload_path = "/api/models/unload/shared#x"',
            'unload_path = "/api/models/unload/shared%2f"',
            "unload_path = false",
        ):
            for scope in ("", '[[local_model.nodes]]\nid = "A"\n'):
                with (
                    self.subTest(field=field, scope=scope),
                    self.assertRaises(ContractError),
                ):
                    local(f'model = "shared"\n{scope}{field}')

    def test_inclusive_limits(self):
        model = "x" * 100
        path = f"/api/models/unload/{model}"
        prefix = "X" * 30
        nodes = ",".join(f'{{id="{prefix}{i:02}"}}' for i in range(16))
        section = local(
            f'model = "{model}"\nunload_path = "{path}"\n'
            f"ram_offload_timeout_seconds = 3600\nnodes = [{nodes}]"
        )
        self.assertEqual(len(section["nodes"]), 16)
        self.assertEqual(section["unload_path"], path)
        self.assertEqual(section["ram_offload_timeout_seconds"], 3600)

    def test_unload_path_must_match_inherited_model(self):
        base = 'model = "shared"\nunload_path = "/api/models/unload/shared"\n'
        with self.assertRaises(ContractError):
            local(base + 'nodes = [{id="A", model="other"}]')
        section = local(base + 'nodes = [{id="A", model="other", unload_path=""}]')
        self.assertEqual(section["unload_path"], "/api/models/unload/shared")
        self.assertEqual(section["nodes"][0]["unload_path"], "")

    def test_unload_requires_a_single_model_segment(self):
        with self.assertRaises(ContractError):
            local(
                'model = "group/draft"\nunload_path = "/api/models/unload/group/draft"'
            )
