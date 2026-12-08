"""External SSHSIG verifier capability and rejection tests."""

import importlib.util
import pathlib
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "approval_verifier", ROOT / "tools/verify_ssh_approval.py"
)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class VerifierTests(unittest.TestCase):
    def test_capability_accepts_fixture_and_rejects_mutation(self):
        self.assertTrue(verifier.capability())

    def test_capability_rejects_indeterminate_second_check(self):
        with mock.patch.object(verifier, "_check", side_effect=[True, None]):
            self.assertFalse(verifier.capability())

    def test_missing_tool_is_fixed_failure(self):
        self.assertFalse(verifier.capability("/nonexistent/ssh-keygen"))

    def test_synthetic_invalid_signature_is_refused(self):
        from test_gate_signature import fixture

        self.assertFalse(verifier.verify_signature(b"message", fixture(), b"not a key"))
