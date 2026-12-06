import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shit import approval


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.now = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)

    def test_round_trip(self):
        approval.record_acknowledgement(self.path, approval.ACK_TEXT, self.now, 1)
        result = approval.current_tier(self.path, self.now)
        self.assertEqual(result.tier, "no-key")
        self.assertEqual(approval.status_line(result), "approval-tier: no-key (acknowledged 2026-01-01)")
        result = approval.current_tier(self.path, self.now + dt.timedelta(days=1))
        self.assertEqual(result.reason, "expired")
        self.assertEqual(approval.status_line(result), "approval-tier: no-key (expired 2026-01-02)")

    def test_invalid_inputs(self):
        for text, days in ((approval.ACK_TEXT + "x", 1), (approval.ACK_TEXT, 0), (approval.ACK_TEXT, 366)):
            with self.assertRaises(approval.ApprovalError) as error:
                approval.record_acknowledgement(self.path, text, self.now, days)
            self.assertNotIn("366", str(error.exception))

    def test_revocation(self):
        with self.assertRaises(approval.ApprovalError):
            approval.record_revocation(self.path, self.now)
        approval.record_acknowledgement(self.path, approval.ACK_TEXT, self.now, 1)
        with self.assertRaises(approval.ApprovalError):
            approval.record_revocation(self.path, self.now - dt.timedelta(seconds=1))
        approval.record_revocation(self.path, self.now)
        self.assertEqual(approval.current_tier(self.path, self.now).reason, "revoked")
        self.assertEqual(approval.status_line(approval.current_tier(self.path, self.now)), "approval-tier: unset")

    def test_tampering(self):
        approval.record_acknowledgement(self.path, approval.ACK_TEXT, self.now, 1)
        path = self.path / "approval.log"
        path.write_bytes(path.read_bytes().replace(b'"schema":1', b'"schema":2'))
        self.assertEqual(approval.current_tier(self.path, self.now).reason, "unverified")

    def test_directory_and_symlink(self):
        self.path.chmod(0o770)
        with self.assertRaises(approval.ApprovalError):
            approval.current_tier(self.path, self.now)
        self.path.chmod(0o700)
        (self.path / "approval.log").symlink_to(self.path / "other")
        with self.assertRaises(approval.ApprovalError):
            approval.current_tier(self.path, self.now)

    def test_oversize(self):
        (self.path / "approval.log").write_bytes(b"x" * 4096 + b"\n")
        self.assertEqual(approval.current_tier(self.path, self.now).reason, "unverified")

    def assert_unverified(self, problem):
        result = approval.current_tier(self.path, self.now)
        self.assertEqual((result.tier, result.reason), ("unset", "unverified"))
        self.assertIn(problem, " ".join(result.problems))

    def entries(self, count=1):
        for _ in range(count):
            approval.record_acknowledgement(self.path, approval.ACK_TEXT, self.now, 1)

    def rewrite(self, entries):
        import json

        from shit.log import GENESIS, chain_hash
        previous = GENESIS
        lines, hashes = [], []
        for entry in entries:
            line = json.dumps(entry, separators=(",", ":")).encode()
            previous = chain_hash(previous, line)
            lines.append(line + b"\n")
            hashes.append(previous.encode() + b"\n")
        (self.path / "approval.log").write_bytes(b"".join(lines))
        (self.path / "approval.chain").write_bytes(b"".join(hashes))

    def parsed(self):
        import json
        return [json.loads(x) for x in (self.path / "approval.log").read_bytes().splitlines()]

    def test_edited_line(self):
        self.entries()
        p = self.path / "approval.log"
        p.write_bytes(p.read_bytes().replace(b'"schema":1', b'"schema":2'))
        self.assert_unverified("chain mismatch")

    def test_deleted_chain_line(self):
        self.entries()
        (self.path / "approval.chain").write_bytes(b"")
        self.assert_unverified("chain length")

    def test_swapped_lines(self):
        self.entries(2)
        p = self.path / "approval.log"
        p.write_bytes(b"\n".join(reversed(p.read_bytes().splitlines())) + b"\n")
        self.assert_unverified("chain mismatch")

    def test_line_without_chain(self):
        self.entries()
        p = self.path / "approval.log"
        p.write_bytes(p.read_bytes() * 2)
        self.assert_unverified("chain length")

    def test_wrong_digest(self):
        self.entries()
        entries = self.parsed(); entries[0]["text_sha256"] = "bad"; self.rewrite(entries)
        self.assert_unverified("wrong text digest")

    def test_wrong_policy(self):
        self.entries()
        entries = self.parsed(); entries[0]["policy_version"] = 2; self.rewrite(entries)
        self.assert_unverified("wrong policy version")

    def test_unknown_kind(self):
        self.entries()
        entries = self.parsed(); entries[0]["kind"] = "unknown"; self.rewrite(entries)
        self.assert_unverified("unknown kind")

    def test_duplicate_id(self):
        self.entries(2)
        entries = self.parsed(); entries[1]["id"] = entries[0]["id"]; self.rewrite(entries)
        self.assert_unverified("duplicate id")

    def test_timestamp_backwards(self):
        self.entries(2)
        entries = self.parsed(); entries[1]["ts"] = (self.now - dt.timedelta(seconds=1)).isoformat(); self.rewrite(entries)
        self.assert_unverified("timestamp backwards")

    def test_future_timestamp(self):
        self.entries()
        entries = self.parsed(); entries[0]["ts"] = (self.now + dt.timedelta(minutes=6)).isoformat(); self.rewrite(entries)
        self.assert_unverified("future timestamp")

    def test_oversized_line(self):
        (self.path / "approval.log").write_bytes(b"x" * approval.MAX_LINE + b"\n")
        self.assert_unverified("oversized line")

    def test_revoked_tier(self):
        self.entries(); approval.record_revocation(self.path, self.now)
        result = approval.current_tier(self.path, self.now)
        self.assertEqual((result.tier, result.reason), ("unset", "revoked"))

    def test_expired_clock(self):
        self.entries()
        result = approval.current_tier(self.path, self.now + dt.timedelta(days=1))
        self.assertEqual((result.tier, result.reason), ("unset", "expired"))

    def test_backward_clock(self):
        self.entries()
        with self.assertRaisesRegex(approval.ApprovalError, "backward clock"):
            approval.record_acknowledgement(self.path, approval.ACK_TEXT, self.now - dt.timedelta(seconds=1), 1)

    def test_group_writable(self):
        self.path.chmod(0o720)
        with self.assertRaises(approval.ApprovalError):
            approval.current_tier(self.path, self.now)

    def test_symlink_log(self):
        (self.path / "approval.log").symlink_to(self.path / "target")
        with self.assertRaises(approval.ApprovalError):
            approval.current_tier(self.path, self.now)

    def test_oversized_log(self):
        (self.path / "approval.log").write_bytes(b"x" * (approval.MAX_BYTES + 1))
        self.assert_unverified("oversized log")

    def test_errors_do_not_echo_input(self):
        with self.assertRaises(approval.ApprovalError) as caught:
            approval.record_acknowledgement(self.path, "secret-value", self.now, 1)
        self.assertNotIn("secret-value", str(caught.exception))
