"""Tests for the future approval prompt's preflight guard."""

import unittest
from unittest.mock import Mock

import _bootstrap  # noqa: F401

from shit import gate_preflight


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.settings = {
            "key_location": "configured-key",
            "method": "configured-method",
            "lifetime_seconds": 45,
        }
        self.prompt = Mock()

    def test_unavailable_prompt_refuses_before_probe_with_fixed_handoff(self):
        for unattended, terminal, handler, reason in (
            (True, True, self.prompt, "non-interactive"),
            (0, True, self.prompt, "non-interactive"),
            (False, False, self.prompt, "no-terminal"),
            (False, True, None, "no-handler"),
            (False, True, "not callable", "no-handler"),
        ):
            probe = Mock(return_value=True)
            with (
                self.subTest(reason=reason),
                self.assertRaises(gate_preflight.PreflightError) as caught,
            ):
                gate_preflight.require_ready(
                    {**self.settings, "non_interactive": unattended},
                    terminal=terminal,
                    handler=handler,
                    key_usable=probe,
                )
            self.assertEqual(
                caught.exception.handoff,
                {
                    "decision": "deny",
                    "reason": reason,
                    "next_action": "retry-interactively",
                },
            )
            self.assertNotIn("configured-key", str(caught.exception))
            probe.assert_not_called()
            self.prompt.assert_not_called()

    def test_unusable_key_refuses_before_prompt(self):
        probe = Mock(return_value=False)
        with self.assertRaises(gate_preflight.PreflightError) as caught:
            gate_preflight.require_ready(
                self.settings, terminal=True, key_usable=probe, handler=self.prompt
            )
            self.prompt()
        self.prompt.assert_not_called()
        probe.assert_called_once_with("configured-method", "configured-key")
        self.assertIn("Configure a usable signing key or token", str(caught.exception))
        self.assertIn("45 seconds", str(caught.exception))
        self.assertIn("prompt without a terminal cannot approve", str(caught.exception))

    def test_no_terminal_and_probe_failure_refuse(self):
        for terminal, probe in (
            (False, Mock(return_value=True)),
            (True, Mock(side_effect=OSError)),
        ):
            with (
                self.subTest(terminal=terminal),
                self.assertRaises(gate_preflight.PreflightError),
            ):
                gate_preflight.require_ready(
                    self.settings,
                    terminal=terminal,
                    key_usable=probe,
                    handler=self.prompt,
                )

    def test_ready_and_invalid_settings(self):
        gate_preflight.require_ready(
            self.settings,
            terminal=True,
            handler=self.prompt,
            key_usable=lambda method, location: True,
        )
        for settings in (
            {},
            {**self.settings, "lifetime_seconds": 0},
            {**self.settings, "key_location": ""},
        ):
            with (
                self.subTest(settings=settings),
                self.assertRaises(gate_preflight.PreflightError),
            ):
                gate_preflight.require_ready(
                    settings,
                    terminal=True,
                    handler=self.prompt,
                    key_usable=lambda method, location: True,
                )
