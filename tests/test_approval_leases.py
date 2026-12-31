"""Lease store tests with a deterministic, test-only signer."""

import hashlib
import json
import os
import stat
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from shit import approval_leases as leases
from shit import audit_chain


def trusted_ancestors():
    """Simulate root ownership of / and temporary directory ancestors only in UID-mapped test sandboxes."""
    roots = {
        (s.st_dev, s.st_ino)
        for s in (
            path.stat()
            for path in (
                Path(tempfile.gettempdir()),
                *Path(tempfile.gettempdir()).parents,
            )
        )
    }
    real = os.fstat

    def metadata(fd):
        info = real(fd)
        if (info.st_dev, info.st_ino) in roots and info.st_uid == 65534:
            fields = list(info)
            fields[stat.ST_UID] = 0
            return os.stat_result(fields)
        return info

    return patch.object(os, "fstat", metadata)


class TestSignerStub:
    @property
    def metadata(self):
        return {"backend": "test-only"}

    def sign(self, payload):
        return hashlib.sha256(b"test-only" + payload).hexdigest()

    def verify(self, payload, signature):
        return self.sign(payload) == signature


OWNER = os.geteuid() + 1
CLIENT = OWNER + 1
ISSUE = "org/demo#12"


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(trusted_ancestors())
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "store"
        self.signer = TestSignerStub()
        self.store = leases.LeaseStore(self.path, self.signer)

    def grant(self, **changes):
        args = {
            "caller_uid": OWNER,
            "target_uid": CLIENT,
            "scope": "api-overflow",
            "issues": [ISSUE, ISSUE],
            "ttl_seconds": 300,
            "budget_microusd_cap": 10,
            "max_calls": 3,
            "note": "sensitive note",
        }
        row = self.store.grant(**(args | changes))
        self.lease_id = row["lease_id"]
        self.file = self.path / self.lease_id / "lease.json"
        return row

    def use(self, **changes):
        args = {
            "caller_uid": CLIENT,
            "scope": "api-overflow",
            "issue": ISSUE,
            "lease_id": self.lease_id,
            "cost_microusd": 3,
        }
        return self.store.authorize_lease(**(args | changes))

    def test_broker_limits_narrow_signed_totals(self):
        self.grant()
        self.use()
        for changes in (
            {"max_calls": 1},
            {"max_microusd": 5},
            {"max_microusd": True},
            {"max_calls": 0},
            {"max_microusd": 100, "cost_microusd": 8},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.use(**changes)
        row = self.use(max_calls=2, max_microusd=6)
        self.assertEqual((row["calls_used"], row["budget_microusd_spent"]), (2, 6))
        self.use()
        with self.assertRaises(ValueError):
            self.use(max_calls=100, cost_microusd=1)

    def test_lifecycle(self):
        row = self.grant()
        self.assertRegex(self.lease_id, r"^[a-f0-9]{32}$")
        self.assertEqual(row["issues"], [ISSUE])
        self.assertEqual(row["expires_at"] - row["created_at"], 300)
        self.assertNotIn("signature", row)
        self.assertNotIn("note", row)
        self.assertEqual(self.store.list_leases(caller_uid=CLIENT), [row])
        self.assertEqual(self.store.list_leases(caller_uid=CLIENT + 1), [])
        self.assertEqual(self.use()["budget_microusd_spent"], 3)
        self.assertEqual(self.store.list_leases(caller_uid=OWNER)[0]["calls_used"], 1)
        before = self.file.read_bytes()
        revoked = self.store.revoke(caller_uid=OWNER, lease_id=self.lease_id)
        self.assertIsNotNone(revoked["revoked_at"])
        with self.assertRaisesRegex(ValueError, "inactive"):
            self.use()
        self.store.refuse(caller_uid=CLIENT)
        events = audit_chain.export_since(self.store.ledger)
        self.assertEqual(
            [e["event"] for e in events],
            [
                "lease.grant",
                "lease.consume",
                "lease.revoke",
                "lease.refuse",
                "lease.refuse",
            ],
        )
        self.assertNotIn("sensitive note", str(events))
        self.assertNotIn(json.loads(before)["signature"], str(events))
        self.file.write_bytes(before)
        with self.assertRaisesRegex(ValueError, "disagrees"):
            self.use()

    def test_issue_and_quantity_contract(self):
        for issues in (
            [],
            [None],
            ["org/demo#*"],
            ["org/*#1"],
            ["org/demo#01"],
            ["org/demo#0"],
            ["org/..#1"],
            ["org/demo#１"],
            [ISSUE + "\n"],
            ISSUE,
        ):
            with self.subTest(issues=issues), self.assertRaises(ValueError):
                self.grant(issues=issues)
        for key in ("max_calls", "ttl_seconds", "budget_microusd_cap"):
            for value in (True, 1.0, 0, -1, 2**54, "1", None):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    self.grant(**{key: value})
        with self.assertRaises(ValueError):
            self.grant(ttl_seconds=43201)
        self.grant(ttl_seconds=43200)
        for cost in (True, 0, -1, 1.0, 11, "1", None):
            with self.subTest(cost=cost), self.assertRaises(ValueError):
                self.use(cost_microusd=cost)
        self.assertEqual(self.use(cost_microusd=10)["calls_used"], 1)
        with self.assertRaisesRegex(ValueError, "budget"):
            self.use(cost_microusd=1)

    def test_authority_and_time(self):
        row = self.grant()
        for override in (
            {"caller_uid": OWNER},
            {"scope": "branch-push"},
            {"issue": "Org/demo#12"},
            {"issue": ISSUE + "3"},
            {"issue": "*"},
            {"lease_id": "../bad"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                self.use(**override)
        with self.assertRaises(ValueError):
            self.store.revoke(caller_uid=CLIENT, lease_id=self.lease_id)
        for now in (row["created_at"] - 1, row["expires_at"]):
            with (
                patch.object(leases.time, "time", return_value=now),
                self.assertRaises(ValueError),
            ):
                self.use()
        self.assertEqual(self.use()["calls_used"], 1)

    def test_same_uid(self):
        with self.assertRaisesRegex(ValueError, "different UIDs"):
            self.grant(caller_uid=os.geteuid())
        with self.assertRaisesRegex(ValueError, "different UIDs"):
            self.grant(target_uid=os.geteuid())
        with self.assertWarnsRegex(RuntimeWarning, "TEST ONLY"):
            self.store = leases.LeaseStore(
                self.path, self.signer, allow_same_uid_for_tests=True
            )
        self.grant(target_uid=os.geteuid())
        self.use(caller_uid=os.geteuid())

    def test_policy(self):
        self.grant(scope="branch-push", budget_microusd_cap=0, max_calls=1)
        self.use(scope="branch-push", cost_microusd=0)
        with self.assertRaisesRegex(ValueError, "call limit"):
            self.use(scope="branch-push", cost_microusd=0)
        with self.assertRaises(ValueError):
            self.grant(scope="custom")
        self.store = leases.LeaseStore(
            self.path, self.signer, allowed_scopes=["custom"]
        )
        self.grant(scope="custom")
        self.use(scope="custom")
        self.store = leases.LeaseStore(self.path, self.signer)
        with self.assertRaisesRegex(ValueError, "scope denied"):
            self.use(scope="custom")

    def test_forbidden_even_if_signed_and_configured(self):
        forbidden = {"merge", "guard-edit", "prd-secrets", "exemptions", "admin", "*"}
        self.store = leases.LeaseStore(
            self.path, self.signer, allowed_scopes=forbidden | {"api-overflow"}
        )
        self.grant()
        row = json.loads(self.file.read_bytes())
        for scope in forbidden:
            with (
                self.subTest(scope=scope),
                self.assertRaisesRegex(ValueError, "scope denied"),
            ):
                self.grant(scope=scope)
            row["scope"] = scope
            payload = leases._digest(row)
            row.update(digest=payload.hex(), signature=self.signer.sign(payload))
            self.file.write_bytes(leases._bytes(row))
            with (
                self.subTest(scope=scope),
                self.assertRaisesRegex(ValueError, "scope denied"),
            ):
                self.use(scope=scope)

    def test_signature_and_checkpoint(self):
        self.grant()
        row = json.loads(self.file.read_bytes())
        for key, value in {
            "note": "edited",
            "created_at": 1,
            "expires_at": 2,
            "ttl_seconds": 301,
            "issues": ["org/demo#1"],
            "scope": "branch-push",
            "issuer_uid": CLIENT,
            "target_uid": OWNER,
            "max_calls": 42,
            "budget_microusd_cap": 42,
            "signer_meta": {"backend": "other"},
            "signature": "forged",
        }.items():
            edited = row | {key: value}
            edited["digest"] = leases._digest(edited).hex()
            self.file.write_bytes(leases._bytes(edited))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "signature"):
                self.use()
        old = self.lease_id
        self.grant()
        records = self.store.list_leases(caller_uid=CLIENT)
        self.assertIn({"lease_id": old, "status": "unverified"}, records)
        self.assertEqual(len(records), 2)
        before = self.file.read_bytes()
        self.use()
        self.file.write_bytes(before)
        with self.assertRaisesRegex(ValueError, "disagrees"):
            self.use()

    def test_modes_links_and_truncated_chain(self):
        self.grant()
        for path in self.path.rglob("*"):
            self.assertEqual(
                stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600
            )
        for path in (self.path, self.file.parent, self.file):
            original = stat.S_IMODE(path.stat().st_mode)
            path.chmod(original | 0o004)
            with self.assertRaises((ValueError, OSError)):
                self.use()
            path.chmod(original)
            moved = path.rename(path.with_suffix(".saved"))
            path.symlink_to(moved)
            with self.assertRaises((ValueError, OSError)):
                self.use()
            path.unlink()
            moved.rename(path)
        self.store.ledger.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "audit chain"):
            self.use()

    def test_failed_publish_denies_replay(self):
        self.grant()
        original = os.rename

        def fail(src, dst, **args):
            if dst == "lease.json":
                raise OSError("simulated interruption")
            original(src, dst, **args)

        with patch.object(os, "rename", fail), self.assertRaises(OSError):
            self.use()
        with self.assertRaisesRegex(ValueError, "disagrees"):
            self.use()

    def test_concurrent_spending(self):
        self.grant(max_calls=8)

        def attempt(_):
            try:
                return self.use()["calls_used"]
            except ValueError as error:
                self.assertIn("budget", str(error))
                return 0

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(
                sorted(pool.map(attempt, range(8))), [0, 0, 0, 0, 0, 1, 2, 3]
            )
        row = self.store.list_leases(caller_uid=OWNER)[0]
        self.assertEqual(row["budget_microusd_spent"], 9)

    @patch.object(audit_chain, "MAX_LEDGER_BYTES", 850)
    def test_rotation_preserves_chain_and_state_across_restarts(self):
        self.grant()
        first = self.lease_id
        ledger = self.store.ledger
        tip = audit_chain.verify(ledger)
        self.grant()
        self.store = leases.LeaseStore(self.path, self.signer)
        self.assertEqual(self.use(lease_id=first)["calls_used"], 1)
        self.store.revoke(caller_uid=OWNER, lease_id=self.lease_id)
        events = audit_chain.export_since(
            ledger, anchor_seq=tip["seq"], anchor_hash=tip["entry_hash"]
        )
        self.assertEqual([row["seq"] for row in events], [1, 2, 3, 4])
        self.assertEqual(audit_chain.export_since(ledger, 2, limit=1), events[2:3])
        segments = sorted(ledger.parent.glob("events.jsonl.sealed.*"))
        self.assertEqual(len(segments), 3)
        for i, path in enumerate([*segments, ledger]):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertLess(path.stat().st_size, audit_chain.MAX_LEDGER_BYTES)
            self.assertEqual(json.loads(path.read_bytes()), events[i])
            if i:
                self.assertEqual(events[i]["prev_hash"], events[i - 1]["entry_hash"])
        self.assertEqual(self.use(lease_id=first)["calls_used"], 2)
        with self.assertRaisesRegex(ValueError, "inactive"):
            self.use()
        segments[0].chmod(0o644)
        with self.assertRaisesRegex(ValueError, "audit chain"):
            self.use(lease_id=first)
        segments[0].chmod(0o600)
        segments[0].write_bytes(segments[0].read_bytes().replace(b"grant", b"Grant"))
        with self.assertRaisesRegex(ValueError, "audit chain"):
            self.use(lease_id=first)
        segments[0].unlink()
        with self.assertRaises(audit_chain.AuditChainError):
            audit_chain.verify(ledger)

    @patch.object(audit_chain, "MAX_LEDGER_BYTES", 1800)
    def test_refusal_cap_survives_restart_and_reserves_state_writes(self):
        for _ in range(10):
            self.store = leases.LeaseStore(self.path, self.signer)
            self.store.refuse(caller_uid=CLIENT)
        ledger = self.store.ledger
        self.assertEqual(audit_chain.verify(ledger)["seq"], 1)
        self.assertLessEqual(ledger.stat().st_size, 450)
        self.grant()
        for _ in range(10):
            with self.assertRaisesRegex(ValueError, "binding"):
                self.use(caller_uid=OWNER)
        self.assertEqual(audit_chain.verify(ledger)["seq"], 2)
        self.use()
        self.store.revoke(caller_uid=OWNER, lease_id=self.lease_id)
        self.assertEqual(audit_chain.verify(ledger)["seq"], 4)

    @patch.object(audit_chain, "MAX_LEDGER_BYTES", 850)
    def test_rotation_rename_failure_preserves_old_checkpoint(self):
        self.grant()
        before = audit_chain.verify(self.store.ledger)
        with (
            patch.object(os, "rename", side_effect=OSError),
            self.assertRaisesRegex(ValueError, "audit chain"),
        ):
            self.use()
        self.assertEqual(audit_chain.verify(self.store.ledger), before)
        self.assertEqual(self.use()["calls_used"], 1)
