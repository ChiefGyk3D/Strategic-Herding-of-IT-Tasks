"""Model reservations for approved lead and coordinator switches."""

import os
import unittest
from unittest.mock import patch

import _bootstrap  # noqa: F401

from shit import router_guard


class LeadSwitchTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ))
        os.environ.pop("SHIT_TASK_CLASS", None)
        self.cfg = {"tiers": {"CYBER_SECURITY": {"model": "reserved-v2"}}}

    def test_approval_alone_cannot_select_reserved_model(self):
        for model in ("reserved-v2", "RESERVED.V2"):
            for tool, data in (
                ("switch_model", {"model": model}),
                ("SwarmModel", {"target": "coordinator", "Model": model}),
            ):
                event = {"tool_name": tool, "tool_input": data}
                with self.subTest(event=event), self.assertRaises(ValueError):
                    router_guard.admit(self.cfg, event, approved_by_user=True)

    def test_reserved_switch_requires_verified_security_class_and_exact_id(self):
        data = {"model": "reserved-v2", "prompt": "security audit"}
        event = {"tool_name": "switch_model", "tool_input": data}
        for verified in ({}, {"task_class": "implementer"}):
            with self.subTest(verified=verified), self.assertRaises(ValueError):
                router_guard.admit(
                    self.cfg, event, approved_by_user=True, trusted_evidence=verified
                )
        trusted = {"task_class": "security"}
        self.assertEqual(
            router_guard.admit(
                self.cfg, event, approved_by_user=True, trusted_evidence=trusted
            ),
            [],
        )
        data["model"] = "RESERVED.V2"
        with self.assertRaises(ValueError):
            router_guard.admit(
                self.cfg, event, approved_by_user=True, trusted_evidence=trusted
            )
