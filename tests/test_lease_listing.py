"""Bounded lease listing over one verified ledger snapshot."""

import os
import tempfile
import tracemalloc
import unittest
from contextlib import contextmanager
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

    def test_scan_counts_every_entry_and_stops_at_first_excess(self):
        row = self.grant()
        (self.store.path / ".ignored").touch()
        root = self.store.path.stat()
        scandir = os.scandir
        seen = []

        def count_entries(entries):
            for entry in entries:
                seen.append(entry.name)
                yield entry

        @contextmanager
        def tracked(directory):
            with scandir(directory) as entries:
                if os.path.samestat(root, os.fstat(directory)):
                    yield count_entries(entries)
                else:
                    yield entries

        with patch.object(leases, "MAX_SCAN_ENTRIES", 3):
            self.assertEqual(self.store.list_leases(caller_uid=CLIENT), [row])
            for i in range(4):
                (self.store.path / f"unrelated-{i}").mkdir()
            with (
                patch.object(os, "scandir", tracked),
                patch.object(self.store, "_locked", side_effect=AssertionError),
                self.assertRaisesRegex(ValueError, "scan limit"),
            ):
                self.store.list_leases(caller_uid=CLIENT, limit=1)
            self.assertEqual(len(seen), 4)

    def test_grant_cannot_make_store_unlistable(self):
        with patch.object(leases, "MAX_SCAN_ENTRIES", 3):
            first = self.grant()
            (self.store.path / "unrelated").touch()
            with self.assertRaisesRegex(ValueError, "scan limit"):
                self.grant()
            self.assertEqual(self.store.list_leases(caller_uid=CLIENT), [first])
            events = audit_chain.export_since(self.store.ledger)
            self.assertEqual(
                [e["event"] for e in events], ["lease.grant", "lease.refuse"]
            )

    def test_replay_retains_only_scanned_ids_across_long_history(self):
        with patch.object(leases.time, "time", return_value=1000):
            expired = self.grant()
        revoked = self.grant()
        for i in range(64):
            audit_chain.append(
                self.store.ledger,
                "lease.grant",
                str(OWNER),
                {"lease_id": f"{i:032x}", "state_hash": "a" * 64},
            )
        revoked = self.store.revoke(caller_uid=OWNER, lease_id=revoked["lease_id"])
        active = self.grant()
        for row in (expired, revoked):
            with self.assertRaisesRegex(ValueError, "inactive"):
                self.store.authorize_lease(
                    caller_uid=CLIENT,
                    lease_id=row["lease_id"],
                    scope="branch-push",
                    issue=ISSUE,
                    cost_microusd=0,
                )
        rows = sorted([expired, revoked, active], key=lambda row: row["lease_id"])
        with (
            patch.object(leases, "MAX_SCAN_ENTRIES", 4),
            patch.object(self.store, "_locked", wraps=self.store._locked) as locked,
        ):
            self.assertEqual(self.store.list_leases(caller_uid=CLIENT), rows)
            self.assertEqual(
                set(locked.call_args.kwargs["snapshot"]),
                {row["lease_id"] for row in rows},
            )

    def test_replay_filters_during_collection(self):
        retained = []

        def stream(ledger, *, visit):
            before = tracemalloc.get_traced_memory()[0]
            for i in range(8192):
                visit(
                    {
                        "event": "lease.grant",
                        "detail": {"lease_id": f"{i:032x}", "state_hash": "a" * 64},
                    }
                )
            # Sample before the collector has a chance to discard unrelated IDs.
            retained.append(tracemalloc.get_traced_memory()[0] - before)

        target = f"{8191:032x}"
        with patch.object(audit_chain, "verify", stream):
            tracing = tracemalloc.is_tracing()
            if not tracing:
                tracemalloc.start()
            try:
                latest = self.store._latest({target})
            finally:
                if not tracing:
                    tracemalloc.stop()
        self.assertEqual(latest, {target: "a" * 64})
        # Even the raw ID characters alone would occupy 256 KiB if retained.
        self.assertLess(retained[0], 128 * 1024)

    def test_replay_rejects_oversized_id_set(self):
        self.grant()
        with (
            patch.object(leases, "MAX_SCAN_ENTRIES", 2),
            self.assertRaisesRegex(ValueError, "scan limit"),
        ):
            self.store._latest({f"{i:032x}" for i in range(3)})

    def test_malformed_latest_hash_invalidates_previous_checkpoint(self):
        lease_id = self.grant()["lease_id"]
        for digest in ("a" * 4096, ["a"] * 64):
            with self.subTest(kind=type(digest)):
                audit_chain.append(
                    self.store.ledger,
                    "lease.consume",
                    str(CLIENT),
                    {"lease_id": lease_id, "state_hash": digest},
                )
                self.assertEqual(self.store._latest({lease_id}), {lease_id: None})
                self.assertEqual(self.store.list_leases(caller_uid=CLIENT), [])

    def test_malformed_lease_for_another_user_stays_private(self):
        other = self.grant(CLIENT + 1)
        visible = self.grant()
        (self.store.path / other["lease_id"] / "lease.json").write_bytes(b"{")
        self.assertEqual(self.store.list_leases(caller_uid=CLIENT), [visible])

    def test_offset_counts_only_verified_visible_rows(self):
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
            [third],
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
