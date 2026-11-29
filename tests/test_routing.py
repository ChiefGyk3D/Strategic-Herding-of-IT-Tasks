"""Behavior tests for configurable model routing."""

import unittest

import _bootstrap

from shit import artifacts, config, routing
from shit.errors import ContractError, ShitError


ROUTING_CONFIG = """\
schema_version = 1

[project]
name = "example-project"

[tracker]
repository = "example-owner/example-repo"

[review]
destination = "reviewer role, report to the lead"

[storage]
root = ".shit"

[log]
file = ".shit/events.jsonl"

[local_model]
context_tokens = 32768

[routing]
models = ["model-a", "model-b", "local-model", "cyber-model-x"]
local_models = ["local-model"]
cyber_model = "cyber-model-x"
gated_models = { model-b = "name the project and reason" }
pace_threshold = 1.0

[routing.tasks.implementer-well-specified]
models = ["model-a", "local-model"]
fallbacks = ["model-b"]
pace_models = ["model-b", "model-a"]

[routing.tasks.adversarial-security-review]
models = ["cyber-model-x"]
"""


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.settings = config.parse(ROUTING_CONFIG)

    def test_resolver_preserves_primary_then_fallback_order(self):
        self.assertEqual(
            routing.resolve(self.settings, "implementer-well-specified"),
            {
                "models": ["model-a", "local-model"],
                "ask_first": [
                    {"model": "model-b", "reason": "name the project and reason"}
                ],
            },
        )

    def test_pace_above_threshold_uses_pace_models(self):
        self.assertEqual(
            routing.resolve(
                self.settings, "implementer-well-specified", current_pace=1.01
            ),
            {
                "models": ["model-a"],
                "ask_first": [
                    {"model": "model-b", "reason": "name the project and reason"}
                ],
            },
        )
        self.assertEqual(
            routing.resolve(
                self.settings, "implementer-well-specified", current_pace=1.0
            ),
            {
                "models": ["model-a", "local-model"],
                "ask_first": [
                    {"model": "model-b", "reason": "name the project and reason"}
                ],
            },
        )

    def test_security_route_has_no_implicit_fallback(self):
        self.assertEqual(
            routing.resolve(self.settings, "adversarial-security-review"),
            {"models": ["cyber-model-x"], "ask_first": []},
        )

    def test_unconfigured_route_degrades_to_any_model(self):
        self.assertEqual(
            routing.resolve(self.settings, "lead"),
            {"models": ["any-model"], "ask_first": []},
        )

    def test_no_models_configured_degrades_to_any_model(self):
        settings = config.parse(ROUTING_CONFIG.split("\n[routing]\n", 1)[0])
        self.assertEqual(
            routing.resolve(settings, "lead"),
            {"models": ["any-model"], "ask_first": []},
        )
        self.assertEqual(
            routing.resolve(settings, "lead", local_only=True),
            {"models": ["local-only"], "ask_first": []},
        )

    def test_local_only_filters_route_or_degrades_explicitly(self):
        self.assertEqual(
            routing.resolve(
                self.settings, "implementer-well-specified", local_only=True
            ),
            {"models": ["local-model"], "ask_first": []},
        )
        self.assertEqual(
            routing.resolve(
                self.settings, "adversarial-security-review", local_only=True
            ),
            {"models": ["local-model"], "ask_first": []},
        )

    def test_unknown_task_class_is_refused(self):
        with self.assertRaises(ContractError) as caught:
            routing.resolve(self.settings, "not-a-task-class")
        self.assertEqual(caught.exception.code, 3)

    def test_current_pace_must_be_a_non_negative_finite_number(self):
        for bad in (True, -0.1, float("inf"), float("nan"), "1.0"):
            with self.subTest(bad=bad):
                with self.assertRaises(ContractError) as caught:
                    routing.resolve(
                        self.settings, "implementer-well-specified", current_pace=bad
                    )
                self.assertEqual(caught.exception.code, 3)


class RoutingConfigTests(unittest.TestCase):
    def test_route_names_must_come_from_operator_model_list(self):
        with self.assertRaises(ContractError) as caught:
            config.parse(ROUTING_CONFIG.replace(
                'fallbacks = ["model-b"]', 'fallbacks = ["unlisted-model"]'
            ))
        self.assertEqual(caught.exception.code, 3)

    def test_absent_pace_threshold_is_off(self):
        settings = config.parse(ROUTING_CONFIG.replace("pace_threshold = 1.0\n", ""))
        self.assertEqual(
            routing.resolve(settings, "implementer-well-specified", current_pace=99),
            {
                "models": ["model-a", "local-model"],
                "ask_first": [
                    {"model": "model-b", "reason": "name the project and reason"}
                ],
            },
        )

    def test_security_primary_must_be_the_named_cyber_model(self):
        with self.assertRaises(ContractError) as caught:
            config.parse(ROUTING_CONFIG.replace(
                'models = ["cyber-model-x"]\n', 'models = ["model-a"]\n'
            ))
        self.assertEqual(caught.exception.code, 3)

    def test_gated_model_requires_nonempty_operator_reason(self):
        with self.assertRaises(ContractError) as caught:
            config.parse(ROUTING_CONFIG.replace(
                'gated_models = { model-b = "name the project and reason" }',
                'gated_models = { model-b = "" }',
            ))
        self.assertEqual(caught.exception.code, 3)

    def test_pace_threshold_must_be_non_negative_and_finite(self):
        for bad in ("-0.1", '"1.0"', "inf", "nan"):
            with self.subTest(bad=bad):
                with self.assertRaises(ContractError) as caught:
                    config.parse(ROUTING_CONFIG.replace("1.0", bad, 1))
                self.assertEqual(caught.exception.code, 3)


class RoutingOutcomeTests(unittest.TestCase):
    def report(self, **extra):
        return {
            "schema": "report",
            "schema_version": 1,
            "id": "report-1",
            "task_id": "task-1",
            "created_at": "2026-11-28T12:00:00Z",
            "actor": "wrapper",
            "outcome": "success",
            "summary": "Completed.",
            "evidence_ids": [],
            **extra,
        }

    def test_report_accepts_optional_model_and_complete_gated_use_metadata(self):
        report = self.report(
            model="model-b",
            gated_project="example-project",
            gated_reason="Ambiguous integration work.",
            gated_first_pass_ci_result="passed",
            gated_findings="none",
            gated_rework_rounds=0,
        )
        self.assertEqual(artifacts.validate("report", report), report)

    def test_report_refuses_partial_gated_use_metadata(self):
        with self.assertRaises(ShitError) as caught:
            artifacts.validate(
                "report",
                self.report(model="model-b", gated_project="example-project"),
            )
        self.assertEqual(caught.exception.code, 3)

