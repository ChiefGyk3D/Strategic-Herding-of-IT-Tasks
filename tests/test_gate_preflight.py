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

    def test_unusable_key_refuses_before_prompt(self):
        probe = Mock(return_value=False)
        with self.assertRaises(gate_preflight.PreflightError) as caught:
            gate_preflight.require_ready(self.settings, terminal=True, key_usable=probe)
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
                    self.settings, terminal=terminal, key_usable=probe
                )

    def test_ready_and_invalid_settings(self):
        gate_preflight.require_ready(
            self.settings, terminal=True, key_usable=lambda method, location: True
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
                    settings, terminal=True, key_usable=lambda method, location: True
                )
