"""Queue policy validation and snapshot contract."""
import dataclasses
import tempfile
import unittest
from pathlib import Path

import _bootstrap
from test_config import GOOD

from shit import config
from shit.errors import ContractError


def policy(instances=(), caps=None):
    section = {"instances": list(instances), "caps": caps or {}}
    return config.queue_providers({"queue_providers": config._check_queue_providers(section)})


class QueueProviders(unittest.TestCase):
    def test_bounds_and_enabled(self):
        names = [f"p{i}" for i in range(64)]
        self.assertEqual(len(policy(names).instances), 64)
        self.assertEqual(policy(["a", "x" * 64], {"a": 0, "x" * 64: 1000}).caps["a"], 0)
        self.assertTrue(policy(["a"], {"a": 0}).caps_enabled)
        self.assertFalse(policy(["a"]).caps_enabled)
        for cap in (-1, 1001, True, 1.5, "1", None):
            with self.subTest(cap=cap), self.assertRaises(ContractError):
                policy(["a"], {"a": cap})
        with self.assertRaises(ContractError):
            policy(names + ["extra"])

    def test_refusals_do_not_echo(self):
        for bad in ("Mixed", "é", "x\n", "", "x" * 65, 42, " padded "):
            with self.subTest(bad=bad):
                with self.assertRaises(ContractError) as caught:
                    policy([bad])
                if isinstance(bad, str) and bad:
                    self.assertNotIn(bad, str(caught.exception))
        for value in (
            {"instances": ["a", "a"]}, {"instances": ["a"], "caps": {"b": 1}},
            {"instances": [], "surprise": 1}, {"instances": "a"},
            {"instances": {}}, {"caps": []}, [],
            {"instances": ["a"], "caps": {"a": {}}},
        ):
            with self.subTest(value=value), self.assertRaises(ContractError):
                config._check_queue_providers(value)

    def test_parse_and_defaults(self):
        empty = config.queue_providers(config.parse(GOOD))
        self.assertEqual(empty.instances, ())
        self.assertEqual(dict(empty.caps), {})
        self.assertFalse(empty.caps_enabled)
        self.assertEqual(empty.fingerprint, policy().fingerprint)
        text = GOOD + '\n[queue_providers]\ninstances = ["b", "a"]\n[queue_providers.caps]\na = 0\n'
        parsed = config.queue_providers(config.parse(text))
        self.assertEqual(parsed.instances, ("b", "a"))
        self.assertEqual(parsed.caps["a"], 0)
        for extra in ('\nqueue_providers = "x"\n', '\n[queue_providers]\nunknown = 1\n'):
            # Put a top-level scalar before the first table.
            source = GOOD.replace('schema_version = 1\n', 'schema_version = 1\nqueue_providers = "x"\n') if ' = "x"' in extra else GOOD + extra
            with self.assertRaises(ContractError):
                config.parse(source)

    def test_fingerprint(self):
        base = policy(["a", "b"], {"a": 1})
        self.assertEqual(base.fingerprint, policy(["b", "a"], {"a": 1}).fingerprint)
        self.assertEqual(policy(["a", "b"], {"a": 1, "b": 2}).fingerprint,
                         policy(["b", "a"], {"b": 2, "a": 1}).fingerprint)
        for changed in (policy(["a", "b", "c"], {"a": 1}), policy(["a"], {"a": 1}),
                        policy(["a", "b"], {"a": 1, "b": 2}), policy(["a", "b"], {"a": 2}),
                        policy(["a", "b"]), policy(["a", "c"], {"a": 1})):
            self.assertNotEqual(base.fingerprint, changed.fingerprint)
        text = GOOD + '\n[queue_providers]\ninstances = ["a"]\n'
        self.assertEqual(config.queue_providers(config.parse(text)).fingerprint,
                         config.queue_providers(config.parse(text.replace('scan = true', 'scan = false'))).fingerprint)
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            path = Path(folder) / "config.toml"
            path.write_text(text)
            self.assertEqual(config.queue_providers(config.read(path, base=folder)).fingerprint,
                             config.queue_providers(config.read(path, base=folder)).fingerprint)
            path.write_text(text.replace('"a"', '"b"'))
            self.assertNotEqual(policy(["a"]).fingerprint, config.queue_providers(config.read(path, base=folder)).fingerprint)

    def test_immutable_snapshot(self):
        cfg = config.parse(GOOD + '\n[queue_providers]\ninstances = ["a"]\n[queue_providers.caps]\na = 1\n')
        result = config.queue_providers(cfg)
        cfg["queue_providers"]["caps"]["a"] = 2
        self.assertEqual(result.caps["a"], 1)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.instances = ()
        with self.assertRaises(TypeError):
            result.caps["a"] = 2


ROOT = _bootstrap.ROOT
if __name__ == "__main__":
    unittest.main()
