"""The roster fingerprint is the key id the gate verifier and the per-key counters use."""

import base64
import datetime as dt
import hashlib
import tempfile
from pathlib import Path

from test_gate_signature import armor, fixture, string
from test_key_roster import P256_G, sk_line, uncompressed
from test_store_queue import Base

from shit import gate_challenge, gate_signature, gate_store, gate_verify, key_roster


def ecdsa_signature(flags=5):
    """Like the shared fixture, but with a real P-256 point, which the roster now insists on."""
    key_type = b"sk-ecdsa-sha2-nistp256@openssh.com"
    key = string(key_type) + string(b"nistp256") + string(uncompressed(*P256_G)) + string(b"ssh:")
    sig = string(key_type) + string(b"s" * 64) + bytes([flags]) + (7).to_bytes(4, "big")
    raw = b"SSHSIG" + (1).to_bytes(4, "big") + string(key) + string(b"shit-approval") + string(b"") + string(b"sha256") + string(sig)
    return armor(raw)


class RosterVerifierBindingTests(Base):
    def test_one_public_key_gives_one_fingerprint_everywhere(self):
        key_types = (b"sk-ssh-ed25519@openssh.com", b"sk-ecdsa-sha2-nistp256@openssh.com")
        for index, key_type in enumerate(key_types):
            start = 100 + index * 1000
            with self.subTest(key_type=key_type), tempfile.TemporaryDirectory() as tmp:
                sig = fixture(flags=5, key_type=key_type) if index == 0 else ecdsa_signature()
                blob = gate_signature.parse_signature(sig).public_key
                line = key_type.decode() + " " + base64.b64encode(blob).decode() + " owner@example"
                directory = Path(tmp) / "keys"
                directory.mkdir(mode=0o700)
                enrolled = key_roster.add(directory, "desk", line, today=dt.date(2026, 12, 14))
                # The verifier takes the key id from the challenge and refuses a mismatch with its own
                # computation, so a challenge naming the roster fingerprint only verifies if they agree.
                nonce = bytes([index + 1]) * 16
                message = gate_challenge.canonical_challenge(
                    "apply", b"request", nonce, start, start + 100, "worker", "policy", enrolled.fingerprint
                )
                gate_store.issue_challenge(self.conn, challenge_bytes=message, created_by="worker", now=start)
                result = gate_verify.verify_approval(
                    self.conn,
                    challenge_bytes=message,
                    signature_bytes=sig,
                    public_key_blob=blob,
                    expected_worker="worker",
                    expected_policy_id="policy",
                    expected_action_class="apply",
                    expected_request_digest=hashlib.sha256(b"request").hexdigest(),
                    now=start + 50,
                    config={"skew": 0},
                    verify_signature=lambda *args, **kwargs: True,
                )
                self.assertEqual(result.key_fingerprint, enrolled.fingerprint)
                row = self.conn.execute(
                    "SELECT key_fingerprint FROM gate_key_counters WHERE key_fingerprint = ?",
                    (enrolled.fingerprint,),
                ).fetchone()
                self.assertIsNotNone(row)

    def test_a_different_fingerprint_is_refused_by_the_verifier(self):
        sig = fixture(flags=5)
        blob = gate_signature.parse_signature(sig).public_key
        other = key_roster.fingerprint(sk_line(9).split()[1])
        message = gate_challenge.canonical_challenge(
            "apply", b"request", b"a" * 16, 100, 200, "worker", "policy", other
        )
        gate_store.issue_challenge(self.conn, challenge_bytes=message, created_by="worker", now=100)
        with self.assertRaises(gate_verify.GateVerifyError):
            gate_verify.verify_approval(
                self.conn,
                challenge_bytes=message,
                signature_bytes=sig,
                public_key_blob=blob,
                expected_worker="worker",
                expected_policy_id="policy",
                expected_action_class="apply",
                expected_request_digest=hashlib.sha256(b"request").hexdigest(),
                now=150,
                config={"skew": 0},
                verify_signature=lambda *args, **kwargs: True,
            )
