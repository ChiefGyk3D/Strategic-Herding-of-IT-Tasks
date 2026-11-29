"""Behavior tests for configurable model routing."""

import unittest

import _bootstrap

from shit import artifacts, config, routing
from shit.errors import ContractError, ShitError

ROOT = _bootstrap.ROOT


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
            {
                "models": ["any-model"],
                "ask_first": [],
                "excluded": ["cyber-model-x", "model-b"],
            },
        )

    def test_no_models_configured_degrades_to_any_model(self):
        settings = config.parse(ROUTING_CONFIG.split("\n[routing]\n", 1)[0])
        self.assertEqual(
            routing.resolve(settings, "lead"),
            {"models": ["any-model"], "ask_first": [], "excluded": []},
        )
        self.assertEqual(
            routing.resolve(settings, "lead", local_only=True),
            {"models": ["local-only"], "ask_first": [], "excluded": []},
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


    def test_huge_integer_pace_is_compared_without_overflow(self):
        self.assertEqual(
            routing.resolve(
                self.settings, "implementer-well-specified", current_pace=10**1000
            )["models"],
            ["model-a"],
        )

    def test_security_pace_without_pace_list_keeps_cyber_primary(self):
        self.assertEqual(
            routing.resolve(
                self.settings, "adversarial-security-review", current_pace=99
            ),
            {"models": ["cyber-model-x"], "ask_first": []},
        )

    def test_degraded_local_result_has_no_gated_leak(self):
        empty_local = config.parse(
            ROUTING_CONFIG.replace('local_models = ["local-model"]', "local_models = []")
        )
        result = routing.resolve(empty_local, "lead", local_only=True)
        self.assertEqual(result["models"], ["local-only"])
        self.assertEqual(result["excluded"], ["cyber-model-x", "model-b"])


class RoutingConfigTests(unittest.TestCase):
    def test_sentinel_names_are_reserved(self):
        for name in ("any-model", "local-only"):
            with self.subTest(name=name):
                with self.assertRaises(ContractError) as caught:
                    config.parse(ROUTING_CONFIG.replace(
                        '"cyber-model-x"]\nlocal', f'"cyber-model-x", "{name}"]\nlocal'
                    ))
                self.assertEqual(caught.exception.code, 3)

    def test_cyber_model_requires_security_route(self):
        with self.assertRaises(ContractError) as caught:
            config.parse(ROUTING_CONFIG.replace(
                '[routing.tasks.adversarial-security-review]\nmodels = ["cyber-model-x"]\n', ""
            ))
        self.assertEqual(caught.exception.code, 3)

    def test_huge_integer_pace_threshold_is_accepted(self):
        settings = config.parse(ROUTING_CONFIG.replace("1.0", "1" + "0" * 400, 1))
        self.assertEqual(settings["routing"]["pace_threshold"], 10**400)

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



SECURITY = (
    "security-review",
    "adversarial-security-review",
    "security-findings-report",
    "security-handoff",
    "security-remediation-advice",
)
NON_SECURITY = tuple(c for c in routing.TASK_CLASSES if c not in SECURITY)


def with_task(task_class, models, *, fallbacks="[]", pace="[]", extra_models=""):
    """Config with one extra route; models is a TOML list literal."""
    return ROUTING_CONFIG + (
        f"\n[routing.tasks.{task_class}]\nmodels = {models}\n"
        f"fallbacks = {fallbacks}\npace_models = {pace}\n"
    )


class CyberTierGateTests(unittest.TestCase):
    def test_security_classes_are_defined_in_one_place(self):
        self.assertEqual(set(routing.SECURITY_CLASSES), set(SECURITY))
        for name in SECURITY:
            self.assertIn(name, routing.TASK_CLASSES)
            self.assertTrue(routing.cyber_allowed(name))

    def test_every_other_class_is_not_allowed(self):
        self.assertTrue(NON_SECURITY)
        for name in NON_SECURITY:
            with self.subTest(task_class=name):
                self.assertFalse(routing.cyber_allowed(name))

    def test_new_or_unknown_class_defaults_to_not_allowed(self):
        self.assertFalse(routing.cyber_allowed("brand-new-class"))
        self.assertFalse(routing.cyber_allowed(""))
        self.assertFalse(routing.cyber_allowed(None))
        added = routing.TASK_CLASSES + ("brand-new-class",)
        self.assertNotIn("brand-new-class", routing.SECURITY_CLASSES)
        self.assertEqual(set(routing.SECURITY_CLASSES) - set(added), set())

    def test_security_report_and_handoff_classes_may_use_cyber_model(self):
        for name in ("security-findings-report", "security-handoff", "security-review",
                     "security-remediation-advice"):
            with self.subTest(task_class=name):
                settings = config.parse(with_task(name, '["cyber-model-x"]'))
                self.assertEqual(
                    routing.resolve(settings, name)["models"], ["cyber-model-x"]
                )

    def test_every_non_security_class_refuses_cyber_in_every_list(self):
        for name in NON_SECURITY:
            for field in ("models", "fallbacks", "pace"):
                with self.subTest(task_class=name, field=field):
                    args = {"models": '["model-a"]'}
                    if field == "models":
                        args["models"] = '["cyber-model-x"]'
                    else:
                        args[field] = '["cyber-model-x"]'
                    with self.assertRaises(ContractError) as caught:
                        config.parse(with_task(name, **args))
                    self.assertEqual(caught.exception.code, 3)

    def test_hostile_spellings_are_refused_naming_only_the_class(self):
        spellings = ("Cyber-Model-X", "CYBER-MODEL-X", " cyber-model-x", "cyber-model-x ",
                     "\tcyber-model-x\t")
        for spelling in spellings:
            for placement in ("models", "fallbacks", "pace"):
                with self.subTest(spelling=spelling, placement=placement):
                    text = ROUTING_CONFIG.replace(
                        '"cyber-model-x"]\nlocal', f'"cyber-model-x", "{spelling}"]\nlocal'
                    )
                    args = {"models": '["model-a"]', placement: f'["{spelling}"]'}
                    text = text + (
                        "\n[routing.tasks.public-voice]\n"
                        f"models = {args['models']}\n"
                        f"fallbacks = {args.get('fallbacks', '[]')}\n"
                        f"pace_models = {args.get('pace', '[]')}\n"
                    )
                    with self.assertRaises(ContractError) as caught:
                        config.parse(text)
                    self.assertEqual(caught.exception.code, 3)
                    self.assertNotIn("model-x", str(caught.exception).lower())

    def test_nested_and_non_text_entries_are_refused(self):
        for bad in ('[["cyber-model-x"]]', "[1]", '[["model-a", ["cyber-model-x"]]]'):
            with self.subTest(bad=bad):
                with self.assertRaises(ContractError) as caught:
                    config.parse(with_task("public-voice", bad))
                self.assertEqual(caught.exception.code, 3)

    def test_error_names_the_class_and_never_the_model(self):
        with self.assertRaises(ContractError) as caught:
            config.parse(with_task("public-voice", '["cyber-model-x"]'))
        text = str(caught.exception)
        self.assertIn("public-voice", text)
        self.assertNotIn("cyber-model-x", text)

    def test_cyber_model_is_not_a_local_model(self):
        with self.assertRaises(ContractError) as caught:
            config.parse(ROUTING_CONFIG.replace(
                'local_models = ["local-model"]',
                'local_models = ["local-model", "cyber-model-x"]',
            ))
        self.assertEqual(caught.exception.code, 3)

    def test_non_cyber_security_class_route_is_allowed(self):
        settings = config.parse(with_task("security-handoff", '["model-a"]'))
        self.assertEqual(routing.resolve(settings, "security-handoff")["models"], ["model-a"])

    def test_resolver_never_returns_cyber_for_non_security_class(self):
        # Settings built by hand, bypassing config.parse: the resolver is a second wall.
        base = config.parse(ROUTING_CONFIG)
        for name in NON_SECURITY:
            for local_only in (False, True):
                for pace in (None, 99):
                    for variant in ("cyber-model-x", " CYBER-Model-X "):
                        with self.subTest(task_class=name, local_only=local_only,
                                          pace=pace, variant=variant):
                            routing_cfg = dict(base["routing"])
                            routing_cfg["local_models"] = ["local-model", variant]
                            routing_cfg["tasks"] = {
                                name: {"models": [variant, "model-a"],
                                       "fallbacks": [variant],
                                       "pace_models": [variant],
                                       "evidence": None}
                            }
                            result = routing.resolve(
                                {"routing": routing_cfg}, name,
                                current_pace=pace, local_only=local_only,
                            )
                            names = result["models"] + [
                                s["model"] for s in result["ask_first"]
                            ]
                            self.assertFalse(
                                any(n.strip().casefold() == "cyber-model-x" for n in names)
                            )

    def test_resolver_degrades_not_cyber_when_only_cyber_was_listed(self):
        base = config.parse(ROUTING_CONFIG)
        routing_cfg = dict(base["routing"])
        routing_cfg["tasks"] = {
            "public-voice": {"models": ["cyber-model-x"], "fallbacks": [],
                             "pace_models": ["cyber-model-x"], "evidence": None}
        }
        routing_cfg["local_models"] = ["cyber-model-x"]
        for local_only in (False, True):
            for pace in (None, 99):
                result = routing.resolve(
                    {"routing": routing_cfg}, "public-voice",
                    current_pace=pace, local_only=local_only,
                )
                self.assertIn(result["models"], (["any-model"], ["local-only"]))
                self.assertIn("cyber-model-x", result["excluded"])

    def test_degraded_modes_report_the_cyber_model_as_excluded(self):
        for name in NON_SECURITY:
            with self.subTest(task_class=name):
                settings = config.parse(ROUTING_CONFIG)
                for local_only in (False, True):
                    result = routing.resolve(settings, name, local_only=local_only)
                    if "excluded" in result:
                        self.assertIn("cyber-model-x", result["excluded"])

    def test_security_class_may_receive_cyber_model_in_degraded_local_mode(self):
        settings = config.parse(ROUTING_CONFIG.replace(
            'local_models = ["local-model"]', "local_models = []"))
        result = routing.resolve(settings, "security-handoff", local_only=True)
        self.assertEqual(result["models"], ["local-only"])
        self.assertNotIn("cyber-model-x", result["excluded"])

    def test_one_provider_config_without_cyber_model_still_works(self):
        text = ROUTING_CONFIG.replace('cyber_model = "cyber-model-x"\n', "").replace(
            '[routing.tasks.adversarial-security-review]\nmodels = ["cyber-model-x"]\n', "")
        settings = config.parse(text)
        self.assertEqual(
            routing.resolve(settings, "lead"),
            {"models": ["any-model"], "ask_first": [], "excluded": ["model-b"]},
        )
