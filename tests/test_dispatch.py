"""Dispatch pass integration tests using the queue adapter's real store."""

from test_store_queue_adapter import AdapterCase

from shit import dispatch, store_queue, store_tasks


class DispatchTests(AdapterCase):
    def test_export_follows_running_intent(self):
        self.task("a")
        seen = []

        def export(task, lease):
            seen.append(
                (
                    task,
                    lease,
                    store_queue.status(self.proj, now=self.tick())["a"]["state"],
                )
            )

        result = dispatch.dispatch_pass(
            self.proj,
            export,
            limit=10,
            now=self.tick(),
            config={},
            provider_policy=None,
            busy_timeout_ms=5000,
        )
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][0], "a")
        self.assertEqual(seen[0][2], "running")
        self.assertEqual(result["counts"]["exported"], 1)

        self.assertEqual(
            store_queue.status(self.proj, now=self.tick())["a"]["state"], "running"
        )
        again = dispatch.dispatch_pass(self.proj, export, limit=10, now=self.tick())
        self.assertEqual(again["counts"]["exported"], 0)
        self.assertEqual(len(seen), 1)

    def test_export_failures_are_isolated_and_retry_is_explicit(self):
        self.task("a")
        store_tasks.create_task(
            self.proj,
            task_id="b",
            title="SECRET hostile $(title)",
            summary="Summary",
            owner="human",
            actor="human",
            now=self.tick(),
        )
        store_queue.enqueue(self.proj, "b", "human", now=self.tick())
        self.task("c")
        seen = []

        def export(task, lease):
            seen.append(task)
            if task == "b":
                raise RuntimeError("SECRET hostile exception")

        result = dispatch.dispatch_pass(self.proj, export, limit=3, now=self.tick())
        self.assertEqual(seen, ["a", "b", "c"])
        self.assertEqual(result["entries"][1], ("b", "failed", "exporter-error"))
        self.assertNotIn("SECRET", repr(result["entries"]))
        self.assertEqual(self.status()["b"]["state"], "failed")
        self.assertIsNone(self.status()["b"]["lease"])
        dispatch.dispatch_pass(self.proj, export, limit=3, now=self.tick())
        self.assertEqual(seen, ["a", "b", "c"])
        store_queue.retry_task(self.proj, "b", now=self.tick())
        self.assertEqual(self.status()["b"]["state"], "ready")

    def test_documented_refusals_have_fixed_reasons(self):
        for name in ("a", "b"):
            self.task(name)

        def export(task, lease):
            if task == "a":
                raise dispatch.PlanRefused("SECRET hostile title and message")
            raise dispatch.AdapterMissing("SECRET hostile title and message")

        result = dispatch.dispatch_pass(self.proj, export, limit=2, now=self.tick())
        self.assertEqual(
            result["entries"],
            (("a", "failed", "plan-refused"), ("b", "failed", "adapter-missing")),
        )
        self.assertEqual(
            [self.status()[name]["state"] for name in ("a", "b")], ["failed", "failed"]
        )

    def test_system_exit_expires_running_to_failed(self):
        self.task("a")

        def export(task, lease):
            raise SystemExit(1)

        with self.assertRaises(SystemExit):
            dispatch.dispatch_pass(self.proj, export, limit=1, now=self.tick())
        self.assertEqual(self.status()["a"]["state"], "running")
        self.assertEqual(
            store_queue.status(self.proj, now=self.tick(100000))["a"]["state"], "failed"
        )

    def test_bounded_pass_continues_without_duplicate_exports(self):
        for name in ("a", "b", "c"):
            self.task(name)
        seen = []
        export = lambda task, lease: seen.append(task)
        first = dispatch.dispatch_pass(
            self.proj, export, now=self.tick(), config={"dispatch": {"limit": 2}}
        )
        self.assertEqual(
            (first["stopped_early"], first["reason"], first["untouched"]),
            (True, "item-limit", 1),
        )
        self.assertEqual(self.status()["c"]["state"], "ready")
        second = dispatch.dispatch_pass(
            self.proj, export, now=self.tick(), config={"dispatch": {"limit": 2}}
        )
        self.assertEqual(seen, ["a", "b", "c"])
        self.assertFalse(second["stopped_early"])

    def test_time_limit_uses_monotonic_clock(self):
        for name in ("a", "b"):
            self.task(name)
        times = iter([0, 0, 2])
        result = dispatch.dispatch_pass(
            self.proj,
            lambda *_: None,
            now=self.tick(),
            max_seconds=1,
            clock=lambda: next(times),
        )
        self.assertEqual((result["reason"], result["untouched"]), ("time-limit", 1))
        self.assertEqual(self.status()["b"]["state"], "ready")

    def test_dispatch_bounds_rejected(self):
        from shit import config

        for key, ceiling in (("limit", 1000), ("max_seconds", 3600)):
            for value in (0, -1, ceiling + 1):
                with self.subTest(key=key, value=value):
                    with self.assertRaises(config.ContractError):
                        config.parse(
                            f"schema_version = 1\n[dispatch]\n{key} = {value}\n"
                        )
                    with self.assertRaises(config.ContractError):
                        dispatch.dispatch_pass(
                            self.proj, lambda *_: None, now=self.tick(), **{key: value}
                        )

    def test_capacity_leaves_remaining_ready(self):
        for name in ("a", "b"):
            self.task(name)
        result = dispatch.dispatch_pass(
            self.proj, lambda *_: None, now=self.tick(), capacity=1
        )
        self.assertEqual((result["reason"], result["untouched"]), ("capacity", 1))
        self.assertEqual(self.status()["b"]["state"], "ready")
