"""Deterministic routing and configuration contract."""

import tempfile
import unittest
from pathlib import Path

from test_config import GOOD

from shit import config, routing
from shit.errors import ContractError
from shit.router import TIERS, attest, route, validate_router


class RouterTests(unittest.TestCase):
    def test_boundaries_and_labels(self):
        for rank, task, inputs in [
            (0, "cheap-mechanical", {}),
            (0, "implementer", {"labels": ["Mechanical"]}),
            (1, "implementer", {"file_count": 3, "diff_lines": 100}),
            (2, "implementer", {"file_count": 4}),
            (2, "implementer", {"diff_lines": 101}),
            (2, "implementer", {"file_count": 10, "diff_lines": 500}),
            (2, "implementer", {"target_paths": ["a", "b", "c", "d"]}),
            (2, "reviewer", {}),
            (3, "implementer", {"file_count": 11}),
            (3, "mechanical", {"diff_lines": 501}),
            (3, "mechanical", {"labels": ["architecture"]}),
            (3, "design-and-judgment", {}),
        ]:
            with self.subTest(task=task, inputs=inputs):
                self.assertEqual(
                    route(task, **inputs)["deterministic_tier"], TIERS[rank]
                )

    def test_path_floor(self):
        for path in ("src/auth.py", "hooks/runner.py", ".github/workflows/build.yml"):
            result = route("mechanical", effort="low", target_paths=[path])
            self.assertEqual(result["deterministic_tier"], "T2_STANDARD")
            self.assertEqual(result["effort"], "medium")

    def test_cyber_never_downgraded(self):
        for task in routing.SECURITY_CLASSES | {"adversarial-reviewer", "security"}:
            result = route(task, effort="low", labels=["mechanical"], override=True)
            self.assertEqual(result["deterministic_tier"], "CYBER_SECURITY")
            self.assertEqual(result["model"], "cyber")
            self.assertEqual(result["effort"], "high")

    def test_high_gate(self):
        for task in ("mechanical", "implementer", "reviewer"):
            for kwargs in (
                {},
                {"round_number": 2},
                {"escalation_proof": {"high_findings": 1}},
                {"round_number": 2, "escalation_proof": {"failed_tests": ["a", "b"]}},
                {"round_number": 2, "escalation_proof": {"high_findings": True}},
                {"round_number": 2, "escalation_proof": {"revert_proof_passed": 0}},
                {"round_number": 2, "escalation_proof": {"other": 1}},
                {"round_number": 2, "escalation_proof": "high-finding"},
            ):
                with self.assertRaises(ValueError):
                    route(task, "high", **kwargs)
            self.assertTrue(route(task, "high", override=True)["escalated"])
            for proof in (
                {"high_findings": 1},
                {"failed_tests": ["a", "b", "a"]},
                {"revert_proof_passed": False},
            ):
                result = route(task, "high", round_number=2, escalation_proof=proof)
                self.assertTrue(result["escalated"])
                self.assertEqual(result["effort"], "high")
                self.assertEqual(
                    result["deterministic_tier"], route(task)["deterministic_tier"]
                )

    def test_reject_malformed_task(self):
        for kwargs in [
            {"file_count": False},
            {"diff_lines": -1},
            {"labels": "mechanical"},
            {"target_paths": ["../auth"]},
            {"target_paths": None},
            {"round_number": 0},
            {"override": "yes"},
            {"escalation_proof": True},
            {"effort": "max"},
        ]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                route("implementer", **kwargs)

    def test_agent_type_mapping(self):
        cfg = validate_router({"agent_types": {"audit-team": "security-review"}})
        self.assertEqual(attest(cfg, None, None, "audit-team"), "security-review")
        with self.assertRaises(ValueError):
            attest(cfg, "worker", None, "audit-team")
        for alias, task in (("security", "worker"), ("audit-team", "invalid")):
            with self.assertRaises(ValueError):
                validate_router({"agent_types": {alias: task}})

    def test_attest(self):
        self.assertEqual(attest({}, None, None, None), "implementer")
        self.assertEqual(
            attest({}, "mechanical", "class: reviewer", "worker"), "mechanical"
        )
        self.assertEqual(
            attest({}, None, "issue: example\nclass: reviewer", "worker"), "reviewer"
        )
        self.assertEqual(
            attest({}, None, None, "adversarial-reviewer"), "adversarial-reviewer"
        )
        for hints in [
            ("unknown", None, None),
            ("implementer", "class: security", None),
            ("security", None, "implementer"),
            ("security", "task_class: reviewer", "security"),
            (None, "class: invalid", None),
            (None, "class: reviewer\nclass: reviewer", None),
            (None, "class:", None),
            (None, None, "invalid"),
        ]:
            with self.subTest(hints=hints), self.assertRaises(ValueError):
                attest({}, *hints)

    def test_config_normalization(self):
        cfg = config.parse(
            GOOD
            + """
[router]
scarce_pool = "limited"
small_lines = 1
[router.tiers.T2_STANDARD]
model = "custom"
"""
        )["router"]
        self.assertEqual(cfg, validate_router(cfg))
        self.assertEqual(
            route("implementer", diff_lines=2, config=cfg)["model"], "custom"
        )
        self.assertEqual(route("lead", config=cfg)["pool"], "limited")
        self.assertEqual(config.parse(GOOD)["router"], validate_router({}))

    def test_standalone_and_full_config(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "shit.toml"
            tables = "[router]\npace_cap = 0.7\n[pace_guard]\nmax_age_seconds = 90\n"
            for prefix in ("", "schema_version = 1\n", GOOD):
                path.write_text(prefix + tables)
                settings = config.read_router(path, base=root)
                self.assertEqual(settings["router"]["pace_cap"], 0.7)
                self.assertEqual(settings["pace_guard"]["max_age_seconds"], 90)
            for invalid in (
                "",
                "[pace_guard]",
                "schema_version=2\n[router]",
                "[router]\n[other]",
                "[router]\n[pace_guard]\nshift_threshold=3",
                "[router]\n[pace_guard]\nmax_age_seconds=-1",
            ):
                path.write_text(invalid)
                with self.subTest(invalid=invalid), self.assertRaises(ContractError):
                    config.read_router(path, base=root)
            with self.assertRaises(ContractError):
                config.parse(tables)

    def test_pinned_cyber_model(self):
        base = (
            GOOD
            + """
[routing]
models = ["pinned"]
cyber_model = "pinned"
[routing.tasks.adversarial-security-review]
models = ["pinned"]
[router]
"""
        )
        cfg = config.parse(base)["router"]
        self.assertEqual(route("security", config=cfg)["model"], "pinned")
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "shit.toml"
            path.write_text(base.removesuffix("[router]\n"))
            implicit = config.read_router(path, base=root)["router"]
            self.assertEqual(implicit, cfg)
        for tier in ("CYBER_SECURITY", "T1_SMALL"):
            model = "other" if tier == "CYBER_SECURITY" else "pinned"
            with self.assertRaises(ContractError):
                config.parse(base + f'tiers.{tier}.model = "{model}"')

    def test_config_rejection(self):
        for entry in (
            'default_class = "security"',
            "weekly_cap_pct = nan",
            "pace_cap = inf",
            "reduce_at_pct = -1",
            "max_concurrent_scarce = true",
            "max_concurrent_scarce = -1",
            "small_lines = -1",
            "standard_files = -1",
            "weekly_cap_pct = -1",
            "pace_cap = -0.5",
            "small_lines = 501",
            "unknown = 1",
            'activity_path = "../state"',
            'telemetry_path = ".shit/router-activity.jsonl"',
            'tiers.T0_MECHANICAL.effort = "high"',
            'tiers.T1_SMALL.pool = "cyber"',
            'telemetry_path = ".shit/router-activity.jsonl.advice.lock"',
            'telemetry_path = ".shit/router-activity.jsonl.lock"',
            'tiers.T1_SMALL.model = "C-yber"',
            'tiers.unknown.pool = "other"',
            "tiers.T2_STANDARD.bad = true",
        ):
            with self.subTest(entry=entry), self.assertRaises(ContractError):
                config.parse(GOOD + "\n[router]\n" + entry)
