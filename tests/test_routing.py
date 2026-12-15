"""Behavior tests for configurable model routing."""

import unittest
from unittest import mock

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
        with self.assertRaises(ContractError) as caught:
            routing.resolve(self.settings, "adversarial-security-review", local_only=True)
        self.assertEqual(caught.exception.code, 3)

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

    def test_non_cyber_security_class_route_is_refused_when_cyber_is_configured(self):
        with self.assertRaises(ContractError) as caught:
            config.parse(with_task("security-handoff", '["model-a"]'))
        self.assertEqual(caught.exception.code, 3)

    def test_security_route_without_cyber_model_configured_is_refused_at_load(self):
        text = ROUTING_CONFIG.replace('cyber_model = "cyber-model-x"\n', "").replace(
            '[routing.tasks.adversarial-security-review]\nmodels = ["cyber-model-x"]\n', "")
        for name in SECURITY:
            with self.subTest(task_class=name):
                with self.assertRaises(ContractError) as caught:
                    config.parse(text + f'\n[routing.tasks.{name}]\nmodels = ["model-a"]\n')
                self.assertEqual(caught.exception.code, 3)

    def test_every_security_row_must_be_exactly_the_cyber_model(self):
        for name in SECURITY:
            for models in ('[]', '["cyber-model-x", "model-a"]'):
                with self.subTest(task_class=name, models=models), self.assertRaises(ContractError):
                    config.parse(with_task(name, models))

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
                            routing_cfg["web_read_roles"] = ["researcher"]
                            routing_cfg["live_host_roles"] = ["researcher"]
                            routing_cfg["local_models"] = ["local-model", variant]
                            routing_cfg["tasks"] = {
                                name: {"models": [variant, "model-a"],
                                       "fallbacks": [variant],
                                       "pace_models": [variant],
                                       "evidence": None}
                            }
                            if name == "live-host" and local_only:
                                # No network-capable local route here: refused, never degraded.
                                with self.assertRaises(ContractError):
                                    routing.resolve({"routing": routing_cfg}, name, current_pace=pace,
                                                    local_only=True, role="researcher")
                                continue
                            result = routing.resolve(
                                {"routing": routing_cfg}, name,
                                current_pace=pace, local_only=local_only, role="researcher",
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
        # live-host has no degraded mode: with no route it is refused (see LiveHostTests).
        for name in (c for c in NON_SECURITY if c != "live-host"):
            with self.subTest(task_class=name):
                settings = config.parse(ROUTING_CONFIG)
                settings["routing"]["web_read_roles"] = ["researcher"]
                for local_only in (False, True):
                    result = routing.resolve(settings, name, local_only=local_only, role="researcher")
                    if "excluded" in result:
                        self.assertIn("cyber-model-x", result["excluded"])

    def test_security_class_is_refused_never_degraded(self):
        settings = config.parse(with_task("security-handoff", '["cyber-model-x"]'))
        for local_only in (False, True):
            for name in SECURITY:
                with self.subTest(task_class=name, local_only=local_only):
                    if name in settings["routing"]["tasks"] and not local_only:
                        self.assertEqual(
                            routing.resolve(settings, name)["models"], ["cyber-model-x"])
                        continue
                    with self.assertRaises(ContractError) as caught:
                        routing.resolve(settings, name, local_only=local_only, role="researcher")
                    self.assertEqual(caught.exception.code, 3)

    def test_security_class_without_configured_cyber_model_is_refused_at_resolve(self):
        text = ROUTING_CONFIG.replace('cyber_model = "cyber-model-x"\n', "").replace(
            '[routing.tasks.adversarial-security-review]\nmodels = ["cyber-model-x"]\n', "")
        settings = config.parse(text)
        self.assertIsNone(settings["routing"]["cyber_model"])
        for name in SECURITY:
            with self.subTest(task_class=name):
                for call in (
                    lambda n=name: routing.resolve(settings, n),
                    lambda n=name: routing.select_model(settings, n, "model-a"),
                ):
                    with self.assertRaises(ContractError) as caught:
                        call()
                    self.assertEqual(caught.exception.code, 3)
                    self.assertIn(name, str(caught.exception))
                    self.assertIn("needs the exact cyber model", str(caught.exception))

    def test_one_provider_config_without_cyber_model_still_works(self):
        text = ROUTING_CONFIG.replace('cyber_model = "cyber-model-x"\n', "").replace(
            '[routing.tasks.adversarial-security-review]\nmodels = ["cyber-model-x"]\n', "")
        settings = config.parse(text)
        self.assertEqual(
            routing.resolve(settings, "lead"),
            {"models": ["any-model"], "ask_first": [], "excluded": ["model-b"]},
        )


CYBER = "cyber-model-x"


def lookalikes():
    """Spellings that fold toward the cyber model id. Non-ASCII built with chr(), never literals."""
    return {
        "upper": "CYBER-MODEL-X",
        "title": "Cyber-Model-X",
        "pad-left": " " + CYBER,
        "pad-right": CYBER + " ",
        "tab": "\t" + CYBER + "\t",
        "punct-removed": "cybermodelx",
        "punct-swapped": "cyber_model_x",
        "punct-inserted": "cyber--model-x",
        "dots": "cyber.model.x",
        "spaces": "cyber model x",
        "zero-width": "cyber" + chr(0x200B) + "-model-x",
        "fullwidth-x": "cyber-model-" + chr(0xFF58),
        "cyrillic-x": "cyber-model-" + chr(0x0445),
        "cyrillic-o": "cyber-m" + chr(0x043E) + "del-x",
        "greek-omicron": "cyber-m" + chr(0x03BF) + "del-x",
        "cyrillic-e": "cyber-model-x".replace("e", chr(0x0435), 1),
    }


# Spellings the deny side must fold to the cyber model (they equal it once folded).
FOLDS_TO_CYBER = ("upper", "title", "pad-left", "pad-right", "tab", "punct-removed", "punct-swapped",
                  "punct-inserted", "dots", "spaces", "zero-width", "fullwidth-x")


def lookalike_config(spelling, task_class, placement):
    import json

    quoted = json.dumps(spelling)
    text = ROUTING_CONFIG.replace(
        '"cyber-model-x"]\nlocal', f'"cyber-model-x", {quoted}]\nlocal')
    models, fallbacks, pace = '["cyber-model-x"]', "[]", "[]"
    if placement == "models":
        models = f"[{quoted}]"
    elif placement == "fallbacks":
        fallbacks = f"[{quoted}]"
    else:
        pace = f"[{quoted}]"
    return text + (
        f"\n[routing.tasks.{task_class}]\nmodels = {models}\n"
        f"fallbacks = {fallbacks}\npace_models = {pace}\n"
    )


class ExactCyberCheckTests(unittest.TestCase):
    def test_lookalikes_are_built_and_distinct(self):
        spellings = lookalikes()
        self.assertGreaterEqual(len(spellings), 10)
        for name, spelling in spellings.items():
            self.assertNotEqual(spelling, CYBER, name)

    def test_exact_helper_is_case_and_unicode_exact(self):
        self.assertTrue(routing.is_cyber_model(CYBER, CYBER))
        for name, spelling in lookalikes().items():
            with self.subTest(spelling=name):
                self.assertFalse(routing.is_cyber_model(spelling, CYBER))
        self.assertFalse(routing.is_cyber_model(None, CYBER))
        self.assertFalse(routing.is_cyber_model(CYBER, None))

    def test_deny_side_folds_lookalikes(self):
        spellings = lookalikes()
        for name in FOLDS_TO_CYBER:
            with self.subTest(spelling=name):
                self.assertTrue(routing.same_model(spellings[name], CYBER))
        self.assertFalse(routing.same_model("model-a", CYBER))

    def test_load_refuses_lookalike_in_every_security_row(self):
        for task_class in SECURITY:
            for placement in ("models", "fallbacks", "pace"):
                for name, spelling in lookalikes().items():
                    with self.subTest(task_class=task_class, placement=placement, spelling=name):
                        with self.assertRaises(ContractError) as caught:
                            config.parse(lookalike_config(spelling, task_class, placement))
                        self.assertEqual(caught.exception.code, 3)

    def test_load_accepts_exact_id_in_every_security_row(self):
        for task_class in SECURITY:
            if task_class == "adversarial-security-review":
                continue
            with self.subTest(task_class=task_class):
                config.parse(with_task(task_class, '["cyber-model-x"]',
                                       fallbacks='["cyber-model-x"]', pace='["cyber-model-x"]'))

    def test_load_refuses_folding_lookalike_in_non_security_rows(self):
        for task_class in NON_SECURITY:
            for name in FOLDS_TO_CYBER:
                with self.subTest(task_class=task_class, spelling=name):
                    with self.assertRaises(ContractError) as caught:
                        config.parse(lookalike_config(lookalikes()[name], task_class, "fallbacks"))
                    self.assertEqual(caught.exception.code, 3)

    def test_load_refuses_lookalike_as_local_model(self):
        for name in FOLDS_TO_CYBER:
            with self.subTest(spelling=name):
                text = lookalike_config(lookalikes()[name], "lead", "models").replace(
                    'local_models = ["local-model"]',
                    f'local_models = ["local-model", {__import__("json").dumps(lookalikes()[name])}]')
                with self.assertRaises(ContractError):
                    config.parse(text)

    def _hand_settings(self, task_class, models, fallbacks, pace, local):
        base = config.parse(ROUTING_CONFIG)
        cfg = dict(base["routing"])
        cfg["web_read_roles"] = ["researcher"]
        cfg["live_host_roles"] = ["researcher"]
        cfg["local_models"] = local
        cfg["tasks"] = {task_class: {"models": models, "fallbacks": fallbacks,
                                     "pace_models": pace, "evidence": None}}
        return {"routing": cfg}

    def test_resolver_returns_only_the_exact_id_for_security_classes(self):
        for task_class in SECURITY:
            for pace in (None, 99):
                with self.subTest(task_class=task_class, pace=pace):
                    settings = self._hand_settings(
                        task_class, [CYBER], [CYBER], [CYBER], ["local-model"])
                    self.assertEqual(
                        routing.resolve(settings, task_class, current_pace=pace),
                        {"models": [CYBER], "ask_first": []})

    def test_resolver_refuses_any_security_row_with_another_model(self):
        # Hand-built settings bypass config.parse: the resolver is the second wall on the effective model.
        others = list(lookalikes().values()) + ["model-a"]
        for task_class in SECURITY:
            for other in others:
                for slot in ("models", "fallbacks", "pace"):
                    for pace in (None, 99):
                        with self.subTest(task_class=task_class, slot=slot, pace=pace):
                            rows = {"models": [CYBER], "fallbacks": [], "pace": [CYBER]}
                            rows[slot] = rows[slot] + [other]
                            settings = self._hand_settings(
                                task_class, rows["models"], rows["fallbacks"], rows["pace"], [])
                            with self.assertRaises(ContractError) as caught:
                                routing.resolve(settings, task_class, current_pace=pace)
                            self.assertEqual(caught.exception.code, 3)

    def test_resolver_refuses_security_without_exact_id_or_cyber_model(self):
        others = list(lookalikes().values()) + ["model-a"]
        for task_class in SECURITY:
            with self.subTest(task_class=task_class, case="no exact id"):
                settings = self._hand_settings(task_class, others, others, others, [])
                with self.assertRaises(ContractError):
                    routing.resolve(settings, task_class)
            for cyber in (None, ""):
                with self.subTest(task_class=task_class, cyber=cyber):
                    settings = self._hand_settings(task_class, [CYBER], [], [], [])
                    settings["routing"]["cyber_model"] = cyber
                    with self.assertRaises(ContractError):
                        routing.resolve(settings, task_class)
            with self.subTest(task_class=task_class, case="no route"):
                settings = self._hand_settings("lead", [CYBER], [], [], [])
                with self.assertRaises(ContractError):
                    routing.resolve(settings, task_class)

    def test_resolver_drops_folding_lookalikes_for_non_security_classes(self):
        spellings = [lookalikes()[n] for n in FOLDS_TO_CYBER]
        for task_class in NON_SECURITY:
            for local_only in (False, True):
                with self.subTest(task_class=task_class, local_only=local_only):
                    settings = self._hand_settings(
                        task_class, spellings + ["model-a"], spellings, spellings,
                        spellings + ["local-model"])
                    if task_class == "live-host" and local_only:
                        # Only lookalikes are local here, so there is no network-capable local route: refused.
                        with self.assertRaises(ContractError):
                            routing.resolve(settings, task_class, current_pace=99, local_only=True,
                                            role="researcher")
                        continue
                    result = routing.resolve(settings, task_class, current_pace=99,
                                             local_only=local_only, role="researcher")
                    returned = result["models"] + [s["model"] for s in result["ask_first"]]
                    for spelling in spellings:
                        self.assertNotIn(spelling, returned)


class WebReadTests(unittest.TestCase):
    def test_allowed_roles_and_pace(self):
        text = ROUTING_CONFIG.replace(
            "pace_threshold = 1.0",
            'pace_threshold = 1.0\nweb_read_roles = ["researcher", "web-fetch"]',
        ) + '\n[routing.tasks.web-read]\nmodels = ["model-a"]\npace_models = ["local-model"]\n'
        settings = config.parse(text)
        for pace, expected in ((None, "model-a"), (1, "model-a"), (2, "local-model")):
            self.assertEqual(routing.resolve(settings, "web-read", role="researcher",
                                             current_pace=pace)["models"], [expected])
        with self.assertRaisesRegex(ContractError, "researcher, web-fetch"):
            routing.resolve(settings, "web-read", role="implementer")
        with self.assertRaises(ContractError):
            routing.select_model(settings, "web-read", "cyber-model-x", role="researcher")
        with self.assertRaises(ContractError):
            config.parse(text.replace('models = ["model-a"]\npace_models',
                                      'models = ["cyber-model-x"]\npace_models'))

    def test_default_refuses(self):
        with self.assertRaisesRegex(ContractError, "allowed roles: none"):
            routing.resolve(config.parse(ROUTING_CONFIG), "web-read", role="researcher")

    def test_invalid_role_lists_are_rejected(self):
        bad = {
            "a string, not a list": '"researcher"',
            "a non-string role": "[1]",
            "an uppercase role": '["Researcher"]',
            "a leading dash": '["-researcher"]',
            "an empty role": '[""]',
            "a role with a space": '["web fetch"]',
            "a duplicate role": '["researcher", "researcher"]',
            "an over-long role": '["' + "a" * 65 + '"]',
            "too many roles": "[" + ", ".join(f'"role-{n}"' for n in range(config._MAX_MODELS + 1)) + "]",
        }
        for label, value in bad.items():
            with self.subTest(label):
                text = ROUTING_CONFIG.replace("pace_threshold = 1.0", f"pace_threshold = 1.0\nweb_read_roles = {value}")
                with self.assertRaisesRegex(ContractError, "web-read roles"):
                    config.parse(text)
        good = ROUTING_CONFIG.replace("pace_threshold = 1.0", 'pace_threshold = 1.0\nweb_read_roles = ["researcher"]')
        self.assertEqual(config.parse(good)["routing"]["web_read_roles"], ["researcher"])


LIVE_HOST_CONFIG = ROUTING_CONFIG.replace(
    "pace_threshold = 1.0",
    'pace_threshold = 1.0\nlive_host_roles = ["operator"]\nno_network_models = ["model-b", "local-model"]',
) + """
[routing.tasks.live-host]
models = ["model-a"]
fallbacks = []
pace_models = ["model-a"]
"""


class LiveHostTests(unittest.TestCase):
    """The live-host class (network, live host or real install work) never reaches a no-network worker."""

    def test_never_routes_to_no_network_in_every_pace_mode(self):
        settings = config.parse(LIVE_HOST_CONFIG)
        blocked = set(settings["routing"]["no_network_models"])
        self.assertTrue(blocked)
        for pace in (None, 0, 1.0, 1.0001, 99):
            for local_only in (False, True):
                with self.subTest(pace=pace, local_only=local_only):
                    if local_only:
                        with self.assertRaises(ContractError):
                            routing.resolve(settings, "live-host", current_pace=pace,
                                            local_only=True, role="operator")
                        continue
                    result = routing.resolve(settings, "live-host", current_pace=pace, role="operator")
                    named = result["models"] + [s["model"] for s in result["ask_first"]]
                    self.assertEqual(result["models"], ["model-a"])
                    self.assertFalse(blocked & set(named))
                    self.assertNotIn(routing.ANY_MODEL, named)
                    self.assertEqual(routing.select_model(settings, "live-host", current_pace=pace,
                                                          role="operator"), "model-a")

    def test_config_changes_the_route(self):
        text = LIVE_HOST_CONFIG.replace('no_network_models = ["model-b", "local-model"]',
                                        'no_network_models = ["local-model"]')
        text = text.replace('models = ["model-a"]\nfallbacks = []\npace_models = ["model-a"]',
                            'models = ["model-a"]\nfallbacks = []\npace_models = ["model-b"]')
        settings = config.parse(text)
        self.assertEqual(routing.resolve(settings, "live-host", role="operator")["models"], ["model-a"])
        # Under pace the gated model is the only entry: no automatic choice remains, so the class refuses.
        with self.assertRaisesRegex(ContractError, "live-host: .*automatic"):
            routing.resolve(settings, "live-host", role="operator", current_pace=2)
        # Marking that worker no-network is refused when the route lists it.
        with self.assertRaisesRegex(ContractError, "no-network"):
            config.parse(text.replace('no_network_models = ["local-model"]',
                                      'no_network_models = ["local-model", "model-b"]'))

    def test_only_no_network_workers_fails_closed(self):
        only = LIVE_HOST_CONFIG.replace('models = ["model-a"]\nfallbacks = []\npace_models = ["model-a"]',
                                        'models = ["model-b"]\nfallbacks = []\npace_models = ["local-model"]')
        with self.assertRaisesRegex(ContractError, "live-host: .*no-network"):
            config.parse(only)
        # The resolver judges the same rows even for settings that skipped the loader.
        settings = config.parse(LIVE_HOST_CONFIG)
        settings["routing"]["tasks"]["live-host"] = {
            "models": ["model-b"], "fallbacks": [], "pace_models": ["local-model"], "evidence": None}
        for pace in (None, 5):
            with self.subTest(pace=pace), self.assertRaisesRegex(ContractError, "live-host: .*no-network"):
                routing.resolve(settings, "live-host", current_pace=pace, role="operator")

    def test_no_route_refuses_instead_of_any_model(self):
        text = LIVE_HOST_CONFIG.split("\n[routing.tasks.live-host]")[0]
        with self.assertRaisesRegex(ContractError, "live-host: .*route"):
            routing.resolve(config.parse(text), "live-host", role="operator")

    def test_empty_route_is_refused(self):
        empty = LIVE_HOST_CONFIG.replace('models = ["model-a"]\nfallbacks = []\npace_models = ["model-a"]',
                                         'models = []\nfallbacks = []\npace_models = []')
        self.assertNotEqual(empty, LIVE_HOST_CONFIG)
        with self.assertRaisesRegex(ContractError, "live-host: .*empty"):
            config.parse(empty)
        settings = config.parse(LIVE_HOST_CONFIG)
        settings["routing"]["tasks"]["live-host"] = {"models": [], "fallbacks": [], "pace_models": [], "evidence": None}
        for pace in (None, 0, 1.0, 5):
            with self.subTest(pace=pace):
                with self.assertRaisesRegex(ContractError, "live-host: .*empty"):
                    routing.resolve(settings, "live-host", current_pace=pace, role="operator")
                with self.assertRaises(ContractError):
                    routing.select_model(settings, "live-host", "local-model", current_pace=pace, role="operator")

    def test_only_gated_route_refuses_without_index_error(self):
        settings = config.parse(LIVE_HOST_CONFIG)
        settings["routing"]["tasks"]["live-host"] = {
            "models": ["model-b"], "fallbacks": [], "pace_models": ["model-b"], "evidence": None}
        settings["routing"]["no_network_models"] = []
        for pace in (None, 0, 1.0, 5):
            for local_only in (False, True):
                with self.subTest(pace=pace, local_only=local_only):
                    with self.assertRaisesRegex(ContractError, "live-host: .*(automatic|network-capable)"):
                        routing.resolve(settings, "live-host", current_pace=pace,
                                        local_only=local_only, role="operator")
                    with self.assertRaises(ContractError):
                        routing.select_model(settings, "live-host", current_pace=pace, role="operator")

    def test_select_model_never_index_errors_on_an_empty_choice(self):
        settings = config.parse(ROUTING_CONFIG)
        with mock.patch.object(routing, "resolve", return_value={"models": [], "ask_first": []}):
            with self.assertRaisesRegex(ContractError, "no automatic model"):
                routing.select_model(settings, "implementer-well-specified")
            with self.assertRaisesRegex(ContractError, "no automatic model"):
                routing.select_model(settings, "implementer-well-specified", "model-a")

    def test_roles_come_from_configuration(self):
        settings = config.parse(LIVE_HOST_CONFIG)
        with self.assertRaisesRegex(ContractError, "allowed roles: operator"):
            routing.resolve(settings, "live-host", role="researcher")
        with self.assertRaises(ContractError):
            routing.resolve(settings, "live-host")
        bare = config.parse(LIVE_HOST_CONFIG.replace('live_host_roles = ["operator"]\n', ""))
        with self.assertRaisesRegex(ContractError, "allowed roles: none"):
            routing.resolve(bare, "live-host", role="operator")

    def test_invalid_settings_are_rejected(self):
        for label, old, new in (
            ("unlisted no-network model", 'no_network_models = ["model-b", "local-model"]',
             'no_network_models = ["nope"]'),
            ("duplicate", 'no_network_models = ["model-b", "local-model"]',
             'no_network_models = ["model-b", "model-b"]'),
            ("not a list", 'no_network_models = ["model-b", "local-model"]', 'no_network_models = "model-b"'),
            ("bad role", 'live_host_roles = ["operator"]', 'live_host_roles = ["Operator"]'),
            ("duplicate role", 'live_host_roles = ["operator"]', 'live_host_roles = ["operator", "operator"]'),
        ):
            with self.subTest(label), self.assertRaises(ContractError):
                config.parse(LIVE_HOST_CONFIG.replace(old, new))

    def test_class_is_known_and_cyber_model_stays_barred(self):
        self.assertIn("live-host", routing.TASK_CLASSES)
        self.assertFalse(routing.cyber_allowed("live-host"))
        with self.assertRaises(ContractError):
            config.parse(LIVE_HOST_CONFIG.replace('models = ["model-a"]\nfallbacks = []\npace_models = ["model-a"]',
                                                  'models = ["cyber-model-x"]\nfallbacks = []\npace_models = []'))
