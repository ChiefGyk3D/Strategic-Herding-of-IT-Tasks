"""Provider identity across claims, replay and exported chains."""
import sqlite3

import _bootstrap  # noqa: F401
from test_store_queue import Base, code_of

from shit import audit_export, config, errors, queue_records, store
from shit.errors import ShitError


def policy():
    return config.queue_providers({"queue_providers": {"instances": ["alpha", "beta"], "caps": {}}})


class ProviderIdentity(Base):
    def test_claim_export_retry_and_guards(self):
        self.task("old")
        old = self.claim("old", kind="human")
        before = store.audit_chains(self.conn)["queue"]
        self.task("new")
        request = {"task_id": "new", "step": "draft", "worker": "w1", "worker_kind": "ai", "provider": "alpha"}
        lease = store.queue_claim(self.conn, request, self.tick(), key="retry", provider_policy=policy())
        self.assertEqual(lease["provider"], "alpha")
        self.assertEqual(store.queue_claim(self.conn, request, self.tick(), key="retry", provider_policy=policy()), lease)
        self.assertEqual(code_of(store.queue_claim, self.conn, {**request, "provider": "beta"}, self.tick(),
                                 key="retry", provider_policy=policy()), errors.REJECTED)
        self.assertNotIn("provider", old)
        self.assertEqual(store.audit_chains(self.conn)["queue"][:len(before)], before)
        self.assertEqual(store.queue_snapshot(self.conn)["new"]["lease"]["provider"], "alpha")
        entries = store.queue_entries(self.conn)
        self.assertEqual(queue_records.replay(entries)["new"]["lease"]["provider"], "alpha")
        body = audit_export.render(store.audit_chains(self.conn))
        audit_export.verify_bytes(body)
        with self.assertRaises(ShitError):
            audit_export.verify_bytes(body.replace(b'"provider":"alpha"', b'"provider":"beta"'))
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE leases SET provider = 'beta' WHERE task_id = 'new'")
        self.consistent()

    def test_rejects_invalid_provider_and_human(self):
        self.task("one")
        request = {"task_id": "one", "step": "draft", "worker": "w1", "worker_kind": "ai"}
        for value in (None, "", "Alpha", "é", "a\n", "a" * 65, 1, "unknown"):
            with self.subTest(value=value):
                self.assertEqual(code_of(store.queue_claim, self.conn, {**request, "provider": value}, self.tick(),
                                         provider_policy=policy()), errors.USAGE)
        self.assertEqual(code_of(store.queue_claim, self.conn,
                                 {**request, "worker_kind": "human", "provider": "alpha"}, self.tick(),
                                 provider_policy=policy()), errors.USAGE)
        self.assertEqual(code_of(store.queue_claim, self.conn, {**request, "extra": 1}, self.tick()), errors.USAGE)
        self.assertEqual(self.count("leases"), 0)
