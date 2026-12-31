"""Bounded lease listing over one verified ledger snapshot."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_approval_leases import CLIENT, ISSUE, OWNER, TestSignerStub, trusted_ancestors

from shit import approval_leases as leases
from shit import audit_chain


class LeaseListingTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(trusted_ancestors())
        root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "store"
        self.store = leases.LeaseStore(root, TestSignerStub())

    def grant(self, target=CLIENT):
        return self.store.grant(
            caller_uid=OWNER,
            target_uid=target,
            scope="branch-push",
            issues=[ISSUE],
            ttl_seconds=300,
            budget_microusd_cap=0,
            max_calls=2,
        )

    def test_one_verified_pass_per_page_and_latest_state(self):
        rows = [self.grant() for _ in range(24)]
        rows.sort(key=lambda row: row["lease_id"])
        rows[8] = self.store.revoke(caller_uid=OWNER, lease_id=rows[8]["lease_id"])
        with (
            patch.object(audit_chain, "verify", wraps=audit_chain.verify) as verify,
            patch.object(audit_chain, "export_since", side_effect=AssertionError),
            patch.object(self.store, "_locked", wraps=self.store._locked) as locked,
        ):
            for page, offset in enumerate(range(0, 29, 7), 1):
                actual = self.store.list_leases(
                    caller_uid=CLIENT, offset=offset, limit=7
                )
                self.assertEqual(actual, rows[offset : offset + 7])
                self.assertEqual(verify.call_count, page)
                self.assertEqual(locked.call_count, min(offset + 7, len(rows)))
                locked.reset_mock()

    def test_offset_counts_visible_rows_including_unverified(self):
        with patch.object(leases, "secrets") as tokens:
            tokens.token_hex.side_effect = (f"{i:032x}" for i in range(1, 9))
            self.grant(CLIENT + 1)
            first = self.grant()
            second = self.grant()
            third = self.grant()
        lease_id = second["lease_id"]
        path = self.store.path / lease_id / "lease.json"
        stale = path.read_bytes()
        self.store.revoke(caller_uid=OWNER, lease_id=lease_id)
        path.write_bytes(stale)
        self.assertEqual(self.store.list_leases(caller_uid=CLIENT, limit=1), [first])
        self.assertEqual(
            self.store.list_leases(caller_uid=CLIENT, offset=1, limit=2),
            [{"lease_id": lease_id, "status": "unverified"}, third],
        )

    def test_page_caps_and_continuation(self):
        rows = sorted((self.grant() for _ in range(3)), key=lambda r: r["lease_id"])
        with patch.object(leases, "MAX_LIST_LIMIT", 2):
            for limit in (None, 3):
                self.assertEqual(
                    self.store.list_leases(caller_uid=CLIENT, limit=limit), rows[:2]
                )
        size = len(leases._bytes({"result": rows[:2]}))
        with patch.object(leases, "MAX_FRAME_BYTES", size):
            self.assertEqual(self.store.list_leases(caller_uid=CLIENT), rows[:2])
            self.assertEqual(
                self.store.list_leases(caller_uid=CLIENT, offset=2), rows[2:]
            )
        with patch.object(leases, "MAX_FRAME_BYTES", size - 1):
            self.assertEqual(self.store.list_leases(caller_uid=CLIENT), rows[:1])
        with patch.object(leases, "MAX_FRAME_BYTES", 1), self.assertRaises(ValueError):
            self.store.list_leases(caller_uid=CLIENT)

    def test_bad_page_parameters(self):
        for fields in (
            {"offset": -1},
            {"offset": False},
            {"limit": 0},
            {"limit": True},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.store.list_leases(caller_uid=CLIENT, **fields)

    def test_invalid_tail_rejects_even_a_one_row_page(self):
        self.grant()
        with self.store.ledger.open("ab") as stream:
            stream.write(b"truncated")
        with self.assertRaisesRegex(ValueError, "audit chain"):
            self.store.list_leases(caller_uid=CLIENT, limit=1)
