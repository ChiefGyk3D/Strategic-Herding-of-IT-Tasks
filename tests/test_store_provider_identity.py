"""Provider identity across claims, replay and exported chains."""
import sqlite3

import _bootstrap  # noqa: F401
from test_config import GOOD
from test_store_queue import Base, code_of
from test_store_queue_adapter import AdapterCase

from shit import audit_export, config, errors, queue_records, store, store_queue
from shit.errors import ShitError


def policy():
    return config.queue_providers({"queue_providers": {"instances": ["alpha", "beta"], "caps": {}}})


class ProviderAdapter(AdapterCase):
    def test_adapter_loads_provider_caps_and_preserves_legacy_default(self):
        path = self.repo / "config.toml"
        path.write_text(GOOD + '\n[queue_providers]\ninstances = ["alpha", "beta"]\n'
                        '[queue_providers.caps]\nalpha = 1\n', encoding="utf-8")
        for name in ("first", "second", "uncapped", "missing", "legacy-one", "legacy-two"):
            self.task(name)
        request = {"task_id": "first", "step": "draft", "worker": "w", "worker_kind": "ai", "provider": "alpha"}
        lease = store_queue.claim(self.proj, request, now=self.tick())
        self.assertEqual(lease["provider"], "alpha")
        self.assertEqual(code_of(store_queue.claim, self.proj, {**request, "task_id": "second"}, now=self.tick()),
                         errors.ILLEGAL_TRANSITION)
        lease = store_queue.claim(self.proj, {**request, "task_id": "uncapped", "provider": "beta"}, now=self.tick())
        self.assertEqual(lease["provider"], "beta")
        missing = {k: v for k, v in {**request, "task_id": "missing"}.items() if k != "provider"}
        self.assertEqual(code_of(store_queue.claim, self.proj, missing, now=self.tick()), errors.USAGE)
        path.write_text(GOOD, encoding="utf-8")
        for name in ("legacy-one", "legacy-two"):
            lease = store_queue.claim(self.proj, {**missing, "task_id": name}, now=self.tick())
            self.assertNotIn("provider", lease)
        self.consistent()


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

    def test_caps_and_legacy_leases(self):
        capped = config.queue_providers({"queue_providers": {"instances": ["alpha", "beta"], "caps": {"alpha": 1}}})
        self.task("legacy")
        legacy = self.claim("legacy")
        self.task("one")
        request = {"task_id": "one", "step": "draft", "worker": "w1", "worker_kind": "ai", "provider": "alpha"}
        self.assertEqual(code_of(store.queue_claim, self.conn, request, self.tick(), provider_policy=capped),
                         errors.ILLEGAL_TRANSITION)
        store.queue_release(self.conn, self.present(legacy), self.tick())
        lease = store.queue_claim(self.conn, request, self.tick(), key="cap-retry", provider_policy=capped)
        self.assertEqual(store.queue_claim(self.conn, request, self.tick(), key="cap-retry", provider_policy=capped), lease)
        self.task("two")
        other = {**request, "task_id": "two"}
        self.assertEqual(code_of(store.queue_claim, self.conn, other, self.tick(), provider_policy=capped),
                         errors.ILLEGAL_TRANSITION)
        self.assertEqual(code_of(store.queue_claim, self.conn, {k: v for k, v in other.items() if k != "provider"},
                                 self.tick(), provider_policy=capped), errors.USAGE)
        store.queue_release(self.conn, self.present(lease), self.tick())
        store.queue_claim(self.conn, other, self.tick(), provider_policy=capped)
        self.consistent()

    def test_zero_absent_human_and_omission(self):
        capped = config.queue_providers({"queue_providers": {"instances": ["alpha", "beta"], "caps": {"alpha": 0}}})
        for name in ("zero", "unlimited", "human", "missing"):
            self.task(name)
        req = {"task_id": "zero", "step": "draft", "worker": "w", "worker_kind": "ai", "provider": "alpha"}
        self.assertEqual(code_of(store.queue_claim, self.conn, req, self.tick(), provider_policy=capped),
                         errors.ILLEGAL_TRANSITION)
        store.queue_claim(self.conn, {**req, "task_id": "unlimited", "provider": "beta"}, self.tick(),
                          provider_policy=capped)
        store.queue_claim(self.conn, {k: v for k, v in {**req, "task_id": "human", "worker_kind": "human"}.items()
                                      if k != "provider"}, self.tick(), provider_policy=capped)
        self.assertEqual(code_of(store.queue_claim, self.conn,
                                 {k: v for k, v in {**req, "task_id": "missing"}.items() if k != "provider"},
                                 self.tick(), provider_policy=capped), errors.USAGE)
        self.consistent()

    def test_renewal_and_cap_reduction(self):
        one = config.queue_providers({"queue_providers": {"instances": ["alpha"], "caps": {"alpha": 1}}})
        zero = config.queue_providers({"queue_providers": {"instances": ["alpha"], "caps": {"alpha": 0}}})
        self.task("first")
        self.task("second")
        req = {"task_id": "first", "step": "draft", "worker": "w", "worker_kind": "ai", "provider": "alpha"}
        lease = store.queue_claim(self.conn, req, self.tick(), provider_policy=one)
        store.queue_renew(self.conn, self.present(lease), self.tick())
        self.assertEqual(self.count("leases"), 1)
        self.assertEqual(code_of(store.queue_claim, self.conn, {**req, "task_id": "second"}, self.tick(),
                                 provider_policy=zero), errors.ILLEGAL_TRANSITION)
        self.assertEqual(self.state("first")["lease"]["lease_id"], lease["lease_id"])
        self.consistent()

    def test_lease_endings_free_capacity(self):
        capped = config.queue_providers({"queue_providers": {"instances": ["alpha"], "caps": {"alpha": 1}}})
        for ending in ("release", "submit", "fail", "hold", "reclaim", "expiry"):
            with self.subTest(ending=ending):
                self.task(ending)
                req = {"task_id": ending, "step": "draft", "worker": "w", "worker_kind": "ai", "provider": "alpha"}
                lease = store.queue_claim(self.conn, req, self.tick(), provider_policy=capped)
                presented = self.present(lease)
                if ending == "submit":
                    store.queue_start(self.conn, presented, self.tick())
                    store.queue_submit(self.conn, presented, self.tick())
                elif ending == "hold":
                    store.queue_hold(self.conn, presented, "owner", "reason", "item", self.tick())
                elif ending == "reclaim":
                    store.queue_reclaim(self.conn, ending, "human", self.tick())
                elif ending == "expiry":
                    self.clock += 1000
                    store.queue_maintain(self.conn, self.tick())
                else:
                    getattr(store, "queue_" + ending)(self.conn, presented, self.tick())
                self.assertEqual(self.count("leases"), 0)
        self.consistent()

    def test_expiry_rollback_and_clock_skew(self):
        from test_store_queue import at

        capped = config.queue_providers({"queue_providers": {"instances": ["alpha"], "caps": {"alpha": 1}}})
        self.task("first")
        self.task("second")
        req = {"task_id": "first", "step": "draft", "worker": "w", "worker_kind": "ai", "provider": "alpha"}
        lease = store.queue_claim(self.conn, req, self.tick(), provider_policy=capped)
        self.assertEqual(code_of(store.queue_claim, self.conn, {**req, "task_id": "second"}, at(0),
                                 provider_policy=capped), errors.FAILED_CLOSED)
        later = at(self.clock + 1000)
        zero = config.queue_providers({"queue_providers": {"instances": ["alpha"], "caps": {"alpha": 0}}})
        self.assertEqual(code_of(store.queue_claim, self.conn, {**req, "task_id": "second"}, later,
                                 provider_policy=zero), errors.ILLEGAL_TRANSITION)
        self.assertEqual(self.state("first")["lease"]["lease_id"], lease["lease_id"])
        store.queue_claim(self.conn, {**req, "task_id": "second"}, later, provider_policy=capped)
        self.consistent()

    def test_concurrent_last_slot(self):
        import multiprocessing
        import random

        from test_store_queue import at

        ctx = multiprocessing.get_context("fork")
        for iteration in range(3):
            names = [f"race-{iteration}-{i}" for i in range(4)]
            for name in names:
                self.task(name)
            random.Random(iteration).shuffle(names)
            gate = ctx.Event()
            results = ctx.Queue()
            processes = [ctx.Process(target=_race_claim, args=(self.repo, name, at(self.clock + 1), gate, results))
                         for name in names]
            for process in processes:
                process.start()
            gate.set()
            outcomes = [results.get(timeout=30) for _ in processes]
            for process in processes:
                process.join(30)
                self.assertEqual(process.exitcode, 0)
            self.assertEqual(outcomes.count(None), 3)
            self.assertEqual(outcomes.count(errors.ILLEGAL_TRANSITION), 1)
            for name in names:
                lease = self.state(name)["lease"]
                if lease is not None:
                    store.queue_release(self.conn, self.present({**lease, "task_id": name}), self.tick(2))
            results.close()
            results.join_thread()
        self.consistent()


def _race_claim(repo, name, now, gate, results):
    from shit.project import Project

    project = Project.open(repo)
    try:
        conn = store.connect(project, busy_timeout_ms=30000)
        try:
            capped = config.queue_providers({"queue_providers": {"instances": ["alpha"], "caps": {"alpha": 3}}})
            request = {"task_id": name, "step": "draft", "worker": "w", "worker_kind": "ai", "provider": "alpha"}
            gate.wait(30)
            results.put(code_of(store.queue_claim, conn, request, now, provider_policy=capped))
        finally:
            conn.close()
    finally:
        project.close()
