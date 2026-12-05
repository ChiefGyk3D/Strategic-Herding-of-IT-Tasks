"""Queue policy validation and snapshot contract."""
import dataclasses
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap
from test_config import GOOD

from shit import config
from shit.errors import ContractError


def policy(instances=(), caps=None):
    section = {"instances": list(instances), "caps": caps or {}}
    return config.queue_providers({"queue_providers": config._check_queue_providers(section)})


class QueueProviders(unittest.TestCase):
    def assert_refused(self, call, message, canary=None):
        with self.assertRaises(ContractError) as caught:
            call()
        error = caught.exception
        self.assertIs(type(error), ContractError)
        self.assertEqual(str(error), message)
        self.assertEqual(error.code, 3)
        self.assertIsNone(error.__cause__)
        if canary:
            self.assertNotIn(canary, str(error))
            self.assertNotIn(canary, repr(error))
            self.assertTrue(error.__context__ is None or error.__suppress_context__)

    def test_bounds_and_enabled(self):
        names = [f"p{i}" for i in range(64)]
        self.assertEqual(len(policy(names).instances), 64)
        self.assertEqual(policy(["a", "x" * 64], {"a": 0, "x" * 64: 1000}).caps["a"], 0)
        self.assertTrue(policy(["a"], {"a": 0}).caps_enabled)
        self.assertFalse(policy(["a"]).caps_enabled)
        for cap in (-1, 1001, True, 1.5, "1", None):
            with self.subTest(cap=cap):
                self.assert_refused(lambda cap=cap: policy(["a"], {"a": cap}), "queue_providers: invalid cap")
        self.assert_refused(lambda: policy(names + ["extra"]), "queue_providers: invalid instance list")

    def test_refusals_do_not_echo(self):
        class EvilStr(str):
            def __hash__(self):
                raise RuntimeError("CANARY")
            def __eq__(self, other):
                raise RuntimeError("CANARY")
        class EvilKey(str):
            __hash__ = str.__hash__
            def __eq__(self, other):
                raise RuntimeError("CANARY")
        class EvilList(list):
            pass
        class EvilDict(dict):
            pass
        class EvilInt(int):
            pass
        cases = [
            (EvilDict(), "invalid table or keys"),
            ({"instances": EvilList()}, "invalid instance list"),
            ({"instances": [EvilStr("canary")]}, "invalid instance slug"),
            ({"caps": EvilDict()}, "caps must be a table"),
            ({"instances": ["a"], "caps": {EvilKey("CANARY"): 1}}, "unknown capped instance"),
            ({"instances": ["a"], "caps": {"a": EvilInt(1)}}, "invalid cap"),
            ({"instances": ["a"], "caps": {"CANARY": 1}}, "unknown capped instance"),
            ({"CANARY": 1}, "invalid table or keys"),
            ({"instances": ["a"], "caps": {"a": "CANARY"}}, "invalid cap"),
            ({"instances": [{"CANARY": 1}]}, "invalid instance slug"),
            ({"instances": ["a", "a"]}, "duplicate instance"),
            ({"instances": "a"}, "invalid instance list"),
            ({"caps": []}, "caps must be a table"),
            ([], "invalid table or keys"),
        ]
        for value, message in cases:
            with self.subTest(message=message, value_type=type(value)):
                self.assert_refused(lambda value=value: config._check_queue_providers(value),
                                    "queue_providers: " + message, "CANARY")
        for bad in ("Mixed", "é", "x\n", "", "x" * 65, 42, " padded ", "-a", "a_b"):
            with self.subTest(bad=bad):
                self.assert_refused(lambda bad=bad: policy([bad]), "queue_providers: invalid instance slug")
        with mock.patch.object(config, "_SLUG") as slug:
            slug.fullmatch.side_effect = BaseException("CANARY")
            self.assert_refused(lambda: config._check_queue_providers({"instances": ["a"]}),
                                "queue_providers: invalid table or keys", "CANARY")
        with mock.patch.object(config, "_SLUG") as slug:
            slug.fullmatch.side_effect = ContractError(3, "CANARY")
            self.assert_refused(lambda: config._check_queue_providers({"instances": ["a"]}),
                                "queue_providers: invalid table or keys", "CANARY")
        self.assert_refused(lambda: config.parse(GOOD + '\n[queue_providers]\ninstances = ["CANARY"]\ninstances = []\n'),
                            "configuration is not valid TOML", "CANARY")

    def test_parser_forms_and_rejections(self):
        table = GOOD + '\n[queue_providers]\ninstances = ["a", "b-"]\n[queue_providers.caps]\na = 1\n'
        expected = config.queue_providers(config.parse(table))
        for definition in (
            'queue_providers.instances = ["a", "b-"]\nqueue_providers.caps.a = 1\n',
            'queue_providers = { instances = ["a", "b-"], caps = { a = 1 } }\n',
        ):
            source = GOOD.replace('schema_version = 1\n', 'schema_version = 1\n' + definition)
            self.assertEqual(config.queue_providers(config.parse(source)), expected)
        invalid = [
            ('[queue_providers]\ninstances = []\ninstances = []\n', 'configuration is not valid TOML'),
            ('[queue_providers.caps]\na = 1\n[queue_providers.caps]\nb = 2\n', 'configuration is not valid TOML'),
            ('[queue_providers]\ncaps.a = 1\n[queue_providers.caps]\nb = 2\n', 'configuration is not valid TOML'),
            ('[queue_providers]\ninstances = ["a"]\n[queue_providers.caps]\na = 1979-05-27T07:32:00Z\n', 'queue_providers: invalid cap'),
            ('[queue_providers]\ninstances = [["a"]]\n', 'queue_providers: invalid instance slug'),
            ('[queue_providers]\ninstances = [{a = 1}]\n', 'queue_providers: invalid instance slug'),
            ('[queue_providers]\ninstances = []\n[queue_providers.caps]\na = 1\n', 'queue_providers: unknown capped instance'),
            ('[queue_providers]\ninstances = ["a", "A"]\n', 'queue_providers: invalid instance slug'),
            ('[queue_providers]\ninstances = ["é", "é"]\n', 'queue_providers: invalid instance slug'),
        ]
        for extra, message in invalid:
            with self.subTest(extra=extra):
                self.assert_refused(lambda extra=extra: config.parse(GOOD + "\n" + extra), message)
        source = GOOD.replace('schema_version = 1\n', 'schema_version = 1\n"queue_providers.caps" = {}\n')
        self.assert_refused(lambda source=source: config.parse(source), "unknown key or table")
        self.assertEqual(policy(["a-"]).instances, ("a-",))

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
            self.assert_refused(lambda source=source: config.parse(source),
                                "queue_providers: invalid table or keys")

    def test_fingerprint(self):
        base = policy(["a", "b"], {"a": 1})
        self.assertEqual(base.fingerprint, "ad2de8681d36c02af7940ed64421a1baa988575c5fb91e1cfb5f8f006792ab3f")
        self.assertNotEqual(policy(["a"]).fingerprint, policy(["a"], {"a": 0}).fingerprint)
        self.assertEqual(policy(["b", "a"]).instances, ("b", "a"))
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
        original = {"instances": ["a"], "caps": {"a": 1}}
        checked = config._check_queue_providers(original)
        original["instances"].append("b")
        original["caps"]["a"] = 2
        self.assertEqual(checked, {"instances": ["a"], "caps": {"a": 1}})
        cfg = config.parse(GOOD + '\n[queue_providers]\ninstances = ["a"]\n[queue_providers.caps]\na = 1\n')
        result = config.queue_providers(cfg)
        before = result.fingerprint
        cfg["queue_providers"]["instances"].append("b")
        cfg["queue_providers"]["caps"]["a"] = 2
        self.assertEqual(result.instances, ("a",))
        self.assertEqual(result.fingerprint, before)
        self.assertEqual(result.caps["a"], 1)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.instances = ()
        with self.assertRaises(TypeError):
            result.caps["a"] = 2


ROOT = _bootstrap.ROOT
if __name__ == "__main__":
    unittest.main()
