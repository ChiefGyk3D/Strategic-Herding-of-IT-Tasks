"""Canonical challenge encoding tests."""

import unittest

from shit.gate_challenge import ChallengeError, canonical_challenge, parse_challenge


class ChallengeTests(unittest.TestCase):
    def test_round_trip_and_reject_noncanonical(self):
        encoded = canonical_challenge(
            "dispatch", b"request", bytes(16), 100, 400, "worker", "policy", "key"
        )
        self.assertEqual(parse_challenge(encoded)["nonce"], "0" * 32)
        with self.assertRaises(ChallengeError):
            parse_challenge(encoded + b" ")
        with self.assertRaises(ChallengeError):
            parse_challenge(encoded.replace(b'"v":1', b'"v":1,"v":1'))
        with self.assertRaises(ChallengeError):
            parse_challenge(b" " * 8193)
