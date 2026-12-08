"""Dispatch pass integration tests using the queue adapter's real store."""

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC
from unittest import mock

from claim_recorder import record_claim_calls
from test_config import GOOD
from test_store_queue_adapter import AdapterCase

from shit import dispatch, store_queue, store_tasks

SUMMARY_KEYS = (
    "exported",
    "failed",
    "held",
    "held-for-capacity",
    "contended",
    "stopped-early",
    "reason",
    "untouched",
)


class DispatchTests(AdapterCase):
    def test_two_passes_read_queue_clock_under_lock(self):
        import contextlib

        from test_store_queue_adapter import at

        for i in range(4):
            self.task(f"clock-{i}")
        original = dispatch.store.write_transaction
        active = []
        ticks = [200]

        @contextlib.contextmanager
        def transaction(conn, **kwargs):
            active.append(conn)
            try:
                with original(conn, **kwargs):
                    yield conn
            finally:
                active.pop()

        def queue_clock():
            if active and active[-1].in_transaction:
                ticks[0] += 1
                return at(ticks[0])
            ticks[0] -= 1
            return at(ticks[0])

        with (
            mock.patch.object(dispatch.store, "write_transaction", transaction),
            mock.patch.object(store_queue, "_now", side_effect=queue_clock),
        ):
            for _ in range(2):
                result = dispatch.dispatch_pass(
                    self.proj, lambda *_: None, now=None, config={}, limit=2
                )
                self.assertEqual(result["counts"]["failed"], 0)
                self.assertEqual(result["counts"]["exported"], 2)

    def test_recorder_captures_status_and_start(self):
        self.task("recorded")
        with record_claim_calls() as calls:
            result = dispatch.dispatch_pass(
                self.proj, lambda *_: None, now=self.tick(), config={}
            )
        self.assertEqual(result["counts"]["failed"], 0, msg=repr(calls))
        self.assertTrue(
            {"status", "claim", "start", "lease"} <= {c["call"] for c in calls},
            msg=repr(calls),
        )

    def test_stale_snapshot_after_completed_pass(self):
        for i in range(4):
            self.task(f"t{i}")
        old = self.tick()
        newer = self.tick()
        snapshot = threading.Event()
        resume = threading.Event()

        def hook():
            if threading.current_thread().name == "stale-pass":
                snapshot.set()
                self.assertTrue(resume.wait(30))

        result = []

        def stale():
            result.append(
                dispatch.dispatch_pass(self.proj, lambda *_: None, now=old, config={})
            )

        with mock.patch.object(dispatch, "after_initial_status", hook):
            thread = threading.Thread(target=stale, name="stale-pass")
            thread.start()
            self.assertTrue(snapshot.wait(30))
            try:
                first = dispatch.dispatch_pass(
                    self.proj, lambda *_: None, now=newer, config={}
                )
            finally:
                resume.set()
                thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(first["counts"]["exported"], 4)
        for i in reversed(range(4)):
            entry = (f"t{i}", "contended", "claimed-elsewhere")
            print("stale running:", entry, result[0]["entries"][i])
            self.assertEqual(result[0]["entries"][i], entry)

    def test_real_lock_retry_and_contention(self):
        for contender in (False, True):
            with self.subTest(contender=contender):
                task = "b" if contender else "a"
                self.task(task)
                conn = dispatch.store.connect(self.proj)
                released = threading.Event()
                exporter = mock.Mock()
                at = self.tick()

                def sleep(
                    _delay,
                    released=released,
                    conn=conn,
                    contender=contender,
                    task=task,
                    at=at,
                ):
                    released.set()
                    conn.execute("ROLLBACK")
                    if contender:
                        store_queue.claim(
                            self.proj,
                            {
                                "task_id": task,
                                "step": "draft",
                                "worker": "other",
                                "worker_kind": "human",
                            },
                            now=at,
                            config={},
                        )

                try:
                    with mock.patch.object(
                        dispatch,
                        "after_initial_status",
                        side_effect=lambda conn=conn: conn.execute("BEGIN IMMEDIATE"),
                    ):
                        result = dispatch.dispatch_pass(
                            self.proj,
                            exporter,
                            now=at,
                            config={},
                            busy_timeout_ms=50,
                            sleep=sleep,
                        )
                finally:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    conn.close()
                self.assertTrue(released.is_set())
                expected = (
                    (task, "contended", "claimed-elsewhere")
                    if contender
                    else (task, "exported", None)
                )
                self.assertIn(expected, result["entries"])
                self.assertEqual(exporter.call_count, 0 if contender else 1)

    def test_real_lock_exhaustion_leaves_ready(self):
        self.task("a")
        conn = dispatch.store.connect(self.proj)
        sleeps = []
        try:
            with mock.patch.object(
                dispatch,
                "after_initial_status",
                side_effect=lambda: conn.execute("BEGIN IMMEDIATE"),
            ):
                result = dispatch.dispatch_pass(
                    self.proj,
                    mock.Mock(),
                    now=self.tick(),
                    config={},
                    busy_timeout_ms=50,
                    sleep=sleeps.append,
                )
        finally:
            conn.execute("ROLLBACK")
            conn.close()
        self.assertEqual(result["entries"], (("a", "failed", "queue"),))
        self.assertEqual(sleeps, [0.02, 0.04])
        self.assertEqual(self.status()["a"]["state"], "ready")
        import io

        from shit import cli_dispatch

        with mock.patch.object(dispatch, "run_configured_pass", return_value=result):
            code = cli_dispatch.main(
                [], cwd=str(self.repo), stdout=io.StringIO(), stderr=io.StringIO()
            )
        self.assertEqual(code, 3)

    def test_claim_timeout_bounded_by_remaining_budget(self):
        self.task("a")
        with mock.patch.object(store_queue, "claim", side_effect=RuntimeError) as claim:
            dispatch.dispatch_pass(
                self.proj,
                mock.Mock(),
                now=self.tick(),
                config={},
                max_seconds=1,
                clock=lambda: 0.25,
            )
        self.assertLessEqual(claim.call_args.kwargs["busy_timeout_ms"], 1000)

    def test_deadline_before_retry_stops_without_claim(self):
        self.task("a")
        elapsed = [0.0]

        def sleep(_delay):
            elapsed[0] = 1.0

        with mock.patch.object(
            store_queue,
            "claim",
            side_effect=sqlite3.OperationalError("database is locked"),
        ) as claim:
            result = dispatch.dispatch_pass(
                self.proj,
                mock.Mock(),
                now=self.tick(),
                config={},
                max_seconds=1,
                clock=lambda: elapsed[0],
                sleep=sleep,
            )
        self.assertEqual(claim.call_count, 1)
        self.assertEqual(result["reason"], "time-limit")
        self.assertEqual(result["stopped_early"], 1)
        self.assertEqual(self.status()["a"]["state"], "ready")

    def test_claim_error_unreadable_then_owned(self):
        # Recorded calls: code 8 / claimed; lifecycle refusal / claimed. The old
        # recorder logged only top-level lease IDs, not nested read results.
        from shit.errors import FAILED_CLOSED, ILLEGAL_TRANSITION, ShitError

        self.task("a")
        for error in (
            ShitError(ILLEGAL_TRANSITION),
            ShitError(FAILED_CLOSED),
            sqlite3.OperationalError("database is locked"),
        ):
            for reads, expected in (
                ([{"state": "dispatched"}], "contended"),
                ([None, {"state": "dispatched"}], "contended"),
                ([None] * 10, "failed"),
            ):
                with self.subTest(error=type(error).__name__, reads=reads):
                    values = iter(reads)
                    with (
                        mock.patch.object(store_queue, "claim", side_effect=error),
                        mock.patch.object(
                            store_queue,
                            "current_lease",
                            side_effect=lambda *a, values=values, **k: next(
                                values, None
                            ),
                        ),
                    ):
                        result = dispatch.dispatch_pass(
                            self.proj,
                            mock.Mock(),
                            now=self.tick(),
                            config={},
                            sleep=lambda _: None,
                        )
                    self.assertEqual(result["entries"][0][1], expected)

    def test_busy_claim_retries_and_exports(self):
        self.task("a")
        original = store_queue.claim
        attempts = []
        sleeps = []

        def claim(*args, **kwargs):
            attempts.append(1)
            if len(attempts) == 1:
                raise sqlite3.OperationalError("database is locked")
            return original(*args, **kwargs)

        with mock.patch.object(store_queue, "claim", side_effect=claim):
            result = dispatch.dispatch_pass(
                self.proj, mock.Mock(), now=self.tick(), config={}, sleep=sleeps.append
            )
        self.assertEqual(result["entries"], (("a", "exported", None),))
        self.assertEqual(len(attempts), 2)
        self.assertEqual(sleeps, [0.02])

    def test_busy_claim_owned_elsewhere_is_contended(self):
        self.task("a")
        original = store_queue.claim
        sleeps = []

        def claim(project, request, **kwargs):
            original(project, request, **kwargs)
            raise sqlite3.OperationalError("database is locked")

        with mock.patch.object(store_queue, "claim", side_effect=claim):
            result = dispatch.dispatch_pass(
                self.proj, mock.Mock(), now=self.tick(), config={}, sleep=sleeps.append
            )
        self.assertEqual(result["entries"], (("a", "contended", "claimed-elsewhere"),))
        self.assertEqual(sleeps, [])

    def test_busy_claim_owner_appears_during_budgeted_sleep(self):
        self.task("a")
        original = store_queue.claim
        elapsed = [0.0]
        request = {}
        at = self.tick()

        def blocked(project, task_request, **kwargs):
            request.update(task_request)
            raise sqlite3.OperationalError("database is locked")

        def sleep(delay):
            original(self.proj, request, now=at, config={})
            elapsed[0] = 1.0

        with mock.patch.object(store_queue, "claim", side_effect=blocked):
            result = dispatch.dispatch_pass(
                self.proj,
                mock.Mock(),
                now=at,
                config={},
                max_seconds=1,
                clock=lambda: elapsed[0],
                sleep=sleep,
            )
        self.assertEqual(result["entries"], (("a", "contended", "claimed-elsewhere"),))

    def test_busy_claim_exhaustion_and_nonbusy_error(self):
        for error, attempts, sleeps_expected in (
            (sqlite3.OperationalError("database is locked"), 3, [0.02, 0.04]),
            (sqlite3.OperationalError("other"), 1, []),
        ):
            with self.subTest(error=error):
                self.task("a") if not self.status().get("a") else None
                sleeps = []
                with mock.patch.object(
                    store_queue, "claim", side_effect=error
                ) as claim:
                    result = dispatch.dispatch_pass(
                        self.proj,
                        mock.Mock(),
                        now=self.tick(),
                        config={},
                        sleep=sleeps.append,
                    )
                self.assertEqual(result["entries"], (("a", "failed", "queue"),))
                self.assertEqual(claim.call_count, attempts)
                self.assertEqual(sleeps, sleeps_expected)

    def test_only_initial_status_snapshot(self):
        self.task("a")
        original = store_queue.status
        calls = []

        def once(*args, **kwargs):
            calls.append(1)
            if len(calls) > 1:
                raise AssertionError("extra snapshot")
            return original(*args, **kwargs)

        with mock.patch.object(store_queue, "status", side_effect=once):
            result = dispatch.dispatch_pass(
                self.proj, mock.Mock(), now=self.tick(), config={}
            )
        self.assertEqual(result["counts"]["exported"], 1)
        self.assertEqual(len(calls), 1)

    def test_snapshot_replay_count_does_not_scale_with_exports(self):
        from shit import store

        for index in range(200):
            self.task("t" + str(index))
        original = store._queued
        counts = []

        def counted(conn, task_id, *args):
            counts.append(task_id)
            return original(conn, task_id, *args)

        with mock.patch.object(store, "_queued", side_effect=counted):
            result = dispatch.dispatch_pass(
                self.proj,
                mock.Mock(),
                now=self.tick(),
                config={},
                limit=2,
                max_seconds=300,
            )
        self.assertEqual(result["counts"]["exported"], 2)
        self.assertLess(len(counts), 260)

    def test_ready_order_and_retry_order(self):
        for task in ("z", "a", "m"):
            self.task(task)
        result = dispatch.dispatch_pass(
            self.proj, mock.Mock(), now=self.tick(), config={}
        )
        self.assertEqual([entry[0] for entry in result["entries"]], ["z", "a", "m"])

    def test_retry_returns_to_back_of_ready_queue(self):
        self.task("a")
        dispatch.dispatch_pass(
            self.proj, mock.Mock(side_effect=RuntimeError()), now=self.tick(), config={}
        )
        self.task("z")
        store_queue.retry_task(self.proj, "a", now=self.tick())
        result = dispatch.dispatch_pass(
            self.proj, mock.Mock(), now=self.tick(), config={}
        )
        self.assertEqual([entry[0] for entry in result["entries"]], ["z", "a"])

    def test_file_routing_security_route_is_used(self):
        self.task("a")
        (self.repo / "config.toml").write_text(
            GOOD
            + '\n[dispatch]\ntask_class = "adversarial-security-review"\n'
            + '\n[routing]\nmodels = ["model-a"]\ncyber_model = "model-a"\n'
            + '\n[routing.tasks.adversarial-security-review]\nmodels = ["model-a"]\n',
            encoding="utf-8",
        )
        export = mock.Mock()
        result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "exported", None),))
        export.assert_called_once()

    def test_file_routing_refuses_before_start(self):
        self.task("a")
        (self.repo / "config.toml").write_text(
            GOOD
            + '\n[dispatch]\ntask_class = "web-read"\n[routing]\nweb_read_roles = []\n',
            encoding="utf-8",
        )
        export = mock.Mock()
        with mock.patch.object(store_queue, "start") as start:
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "held", "routing-refused"),))
        export.assert_not_called()
        start.assert_not_called()

    def test_file_without_routing_and_dispatch_bounds(self):
        for task in ("a", "b"):
            self.task(task)
        (self.repo / "config.toml").write_text(
            GOOD
            + "\n[dispatch]\nlimit = 1\nmax_seconds = 7\nlease_seconds = 120\n"
            + 'task_class = "lead"\n',
            encoding="utf-8",
        )
        export = mock.Mock()
        with mock.patch(
            "shit.routing.resolve", wraps=dispatch.routing.resolve
        ) as resolve:
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["reason"], "item-limit")
        self.assertEqual(result["entries"], (("a", "exported", None),))
        self.assertEqual(resolve.call_args.args[1], "lead")
        lease = export.call_args.args[1]
        self.assertEqual(
            lease["expires_at"], dispatch.store._plus(lease["claimed_at"], 120)
        )
        with mock.patch.object(store_queue, "status", wraps=store_queue.status):
            result = dispatch.dispatch_pass(
                self.proj, export, now=self.tick(), clock=iter([0, 7]).__next__
            )
        self.assertEqual(result["reason"], "time-limit")

    def test_file_malformed_routing_rejected_before_claim(self):
        self.task("a")
        (self.repo / "config.toml").write_text(
            GOOD + "\n[routing]\nmodels = 42\n", encoding="utf-8"
        )
        with (
            mock.patch.object(store_queue, "claim") as claim,
            self.assertRaises(dispatch.config_mod.ContractError),
        ):
            dispatch.dispatch_pass(self.proj, mock.Mock(), now=self.tick())
        claim.assert_not_called()
        self.assertEqual(self.status()["a"]["state"], "ready")

    def test_routing_refused_before_start(self):
        self.task("a")
        events = []
        claim, hold = store_queue.claim, store_queue.hold

        def record_claim(*args, **kwargs):
            events.append("claim")
            return claim(*args, **kwargs)

        def record_hold(*args, **kwargs):
            events.append("hold")
            return hold(*args, **kwargs)

        with (
            mock.patch.object(store_queue, "claim", side_effect=record_claim),
            mock.patch.object(store_queue, "hold", side_effect=record_hold),
            mock.patch.object(store_queue, "start") as start,
        ):
            export = mock.Mock()
            result = dispatch.dispatch_pass(
                self.proj,
                export,
                now=self.tick(),
                config={"dispatch": {"task_class": "security-review"}},
            )
        self.assertEqual(events, ["claim", "hold"])
        start.assert_not_called()
        export.assert_not_called()
        self.assertEqual(result["entries"], (("a", "held", "routing-refused"),))
        self.assertEqual(result["counts"]["held"], 1)
        self.assertEqual(self.status()["a"]["state"], "hold-owner")

    def test_routing_error_and_configured_class(self):
        self.task("a")
        with mock.patch("shit.routing.resolve", side_effect=RuntimeError("secret")):
            result = dispatch.dispatch_pass(
                self.proj, mock.Mock(), now=self.tick(), config={}
            )
        self.assertEqual(result["entries"], (("a", "held", "routing-error"),))
        self.task("b")
        result = dispatch.dispatch_pass(
            self.proj,
            mock.Mock(),
            now=self.tick(),
            config={"dispatch": {"task_class": "implementer-well-specified"}},
        )
        self.assertEqual(result["entries"], (("b", "exported", None),))

    def test_routing_capacity_accounts_for_every_task(self):
        for i in range(12):
            self.task(f"t{i:02}")
        from shit import routing

        original = routing.resolve
        calls = iter(range(12))

        def resolve(*args, **kwargs):
            if next(calls) % 2 == 0:
                return original({}, "security-review")
            return original(*args, **kwargs)

        with mock.patch.object(routing, "resolve", side_effect=resolve):
            result = dispatch.dispatch_pass(
                self.proj, lambda *_: None, now=self.tick(), config={}, capacity=3
            )
        entries = {entry[0]: entry[1] for entry in result["entries"]}
        states = self.status()
        for task, state in states.items():
            if task in entries:
                self.assertIn(
                    (entries[task], state["state"]),
                    (
                        ("held", "hold-owner"),
                        ("exported", "running"),
                        ("failed", "failed"),
                        ("held-for-capacity", "ready"),
                    ),
                )
            else:
                self.assertEqual(
                    (result["reason"], state["state"]), ("capacity", "ready")
                )
        self.assertEqual(result["counts"]["held"], 3)

    def test_dispatch_task_class_config_validation(self):
        from shit import config

        config.parse(GOOD + '\n[dispatch]\ntask_class = "lead"\n')
        with self.assertRaises(config.ContractError):
            config.parse(GOOD + '\n[dispatch]\ntask_class = "unknown"\n')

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

    def test_failure_does_not_stop_pass(self):
        for name in ("a", "b", "c"):
            self.task(name)

        def export(task, lease):
            if task == "b":
                raise RuntimeError()

        result = dispatch.dispatch_pass(self.proj, export, now=self.tick(), config={})
        self.assertEqual(
            (result["stopped_early"], result["reason"], result["untouched"]),
            (False, None, 0),
        )
        self.assertEqual(result["entries"][1], ("b", "failed", "exporter-error"))

    def test_provider_capacity_holds_ready_task(self):
        from shit import config

        for name in ("a", "b", "c"):
            self.task(name)
        policy = config.queue_providers(
            {"queue_providers": {"instances": ["p"], "caps": {"p": 1}}}
        )
        result = dispatch.dispatch_pass(
            self.proj,
            lambda *_: None,
            now=self.tick(),
            config={},
            provider_policy=policy,
        )
        self.assertEqual(result["entries"][1], ("b", "held-for-capacity", "capacity"))
        self.assertEqual(
            (result["stopped_early"], result["reason"], result["untouched"]),
            (True, "capacity", 1),
        )
        self.assertEqual(self.status()["b"]["state"], "ready")

    def test_start_failure_releases_claim(self):
        self.task("a")
        export = mock.Mock()
        with mock.patch.object(store_queue, "start", side_effect=RuntimeError()):
            result = dispatch.dispatch_pass(
                self.proj, export, now=self.tick(), config={}
            )
        export.assert_not_called()
        self.assertEqual(result["entries"], (("a", "failed", "queue"),))
        self.assertEqual(self.status()["a"]["state"], "ready")

    def test_dispatch_claim_is_script(self):
        self.task("a")
        leases = []
        dispatch.dispatch_pass(
            self.proj,
            lambda task, lease: leases.append(lease),
            now=self.tick(),
            config={},
        )
        self.assertEqual(
            (leases[0]["worker_kind"], leases[0]["worker"], leases[0]["step"]),
            ("script", "dispatcher", "draft"),
        )

    def test_config_source_precedence(self):
        from shit import config

        policy = config.queue_providers(
            {"queue_providers": {"instances": [], "caps": {}}}
        )
        with mock.patch.object(
            dispatch.config_mod, "read_in", return_value={"dispatch": {"limit": 1}}
        ) as read:
            for name in ("a", "b"):
                self.task(name)
            result = dispatch.dispatch_pass(
                self.proj, lambda *_: None, now=self.tick(), provider_policy=policy
            )
            self.assertEqual(result["reason"], "item-limit")
            read.assert_called()
        with mock.patch.object(
            dispatch.config_mod, "read_in", side_effect=AssertionError()
        ):
            result = dispatch.dispatch_pass(
                self.proj,
                lambda *_: None,
                now=self.tick(),
                config={},
                provider_policy=policy,
            )
            self.assertFalse(result["stopped_early"])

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
        times = iter([0, 0, 0, 2])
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

    def test_configured_lease_duration_and_bounds(self):
        from shit import config, store

        self.task("a")
        leases = []
        dispatch.dispatch_pass(
            self.proj,
            lambda task, lease: leases.append(lease),
            now=self.tick(),
            config={"dispatch": {"lease_seconds": 120}},
        )
        self.assertEqual(
            leases[0]["expires_at"], store._plus(leases[0]["claimed_at"], 120)
        )
        for value in (0, 59, 86401, True):
            with self.subTest(value=value), self.assertRaises(config.ContractError):
                config.parse(
                    GOOD + f"\n[dispatch]\nlease_seconds = {str(value).lower()}\n"
                )
        for value in (60, 86400):
            config.parse(GOOD + f"\n[dispatch]\nlease_seconds = {value}\n")

    def test_simultaneous_passes_export_only_claimed_tasks_once(self):
        for i in range(12):
            self.task(f"t{i:02}")
        now = self.tick()
        barrier = threading.Barrier(2, timeout=30)
        lock = threading.Lock()
        seen = []
        claimed = {}
        original_claim = store_queue.claim

        def snapshot():
            barrier.wait()

        def claim(*args, **kwargs):
            lease = original_claim(*args, **kwargs)
            with lock:
                claimed[(threading.get_ident(), lease["task_id"])] = lease["lease_id"]
            return lease

        def export(task, lease):
            with lock:
                seen.append(
                    (
                        task,
                        lease["lease_id"],
                        claimed.get((threading.get_ident(), task)),
                    )
                )

        with (
            mock.patch.object(dispatch, "after_initial_status", snapshot, create=True),
            mock.patch.object(store_queue, "claim", side_effect=claim),
            record_claim_calls() as calls,
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            futures = [
                pool.submit(
                    dispatch.dispatch_pass,
                    self.proj,
                    export,
                    now=now,
                    config={},
                    busy_timeout_ms=30000,
                )
                for _ in range(2)
            ]
            results = [future.result(timeout=60) for future in futures]
        message = f"results={results!r} calls={calls!r}"
        self.assertCountEqual(
            [item[0] for item in seen], [f"t{i:02}" for i in range(12)], msg=message
        )
        self.assertTrue(
            all(lease_id == claimed_id for _, lease_id, claimed_id in seen), msg=message
        )
        self.assertEqual(
            sum(result["counts"]["exported"] for result in results), 12, msg=message
        )
        self.assertTrue(
            all(result["counts"]["failed"] == 0 for result in results), msg=message
        )
        self.assertEqual(
            sum(result["counts"]["contended"] for result in results), 12, msg=message
        )
        self.consistent()

    def test_capacity_leaves_remaining_ready(self):
        for name in ("a", "b"):
            self.task(name)
        result = dispatch.dispatch_pass(
            self.proj, lambda *_: None, now=self.tick(), capacity=1
        )
        self.assertEqual((result["reason"], result["untouched"]), ("capacity", 1))
        self.assertEqual(self.status()["b"]["state"], "ready")


class DispatchCLITests(AdapterCase):
    def test_invalid_config_uses_contract_code(self):
        import io

        from shit import _cli, cli_dispatch, config

        for text in (
            "[",
            GOOD + "\nunknown_key = 1\n",
            GOOD + "\n[dispatch]\nlimit = 0\n",
        ):
            with self.subTest(text=text):
                (self.repo / "config.toml").write_text(text, encoding="utf-8")
                with self.assertRaises(config.ContractError) as caught:
                    config.read_in(self.proj)
                out, err = io.StringIO(), io.StringIO()
                code = cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err)
                self.assertEqual(code, _cli.error_code(caught.exception))
                self.assertEqual(
                    err.getvalue(), f"shit: {_cli.ALL_MESSAGES[code]} (exit {code})\n"
                )

    def test_failed_dispatch_exit_is_valid_event(self):
        import io

        from shit import cli_dispatch, records

        self.task("a")
        with mock.patch.object(
            dispatch,
            "exporter_factory_hook",
            lambda p, d: mock.Mock(side_effect=RuntimeError()),
        ):
            code = cli_dispatch.main(
                [], cwd=str(self.repo), stdout=io.StringIO(), stderr=io.StringIO()
            )
        conn = dispatch.store.connect(self.proj)
        try:
            seq, previous, digest, event = dispatch.store._next_event(
                conn,
                "a",
                "wrapper",
                "command_failed",
                "failed",
                "9998-01-01T00:00:00Z",
                exit_code=code,
            )
            records.validate_event(event)
            self.assertEqual(event["exit_code"], code)
            with dispatch.store.write_transaction(conn):
                conn.execute(
                    "INSERT INTO events (seq, id, task_id, timestamp, actor, event, message, record_id, exit_code, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        seq,
                        event["id"],
                        event["task_id"],
                        event["timestamp"],
                        event["actor"],
                        event["event"],
                        event["message"],
                        event["record_id"],
                        code,
                        previous,
                        digest,
                    ),
                )
            self.assertEqual(dispatch.store.list_events(conn)[-1]["exit_code"], code)
            from shit import audit_export

            audit_export.verify_bytes(
                audit_export.render(dispatch.store.audit_chains(conn))
            )
        finally:
            conn.close()

    def test_ambiguous_claim_with_readable_lease_is_contended_and_not_replayed(self):
        self.task("a")
        real_claim = store_queue.claim

        def ambiguous(*args, **kwargs):
            real_claim(*args, **kwargs)
            raise sqlite3.OperationalError("database is locked")

        with (
            mock.patch.object(store_queue, "claim", side_effect=ambiguous),
            record_claim_calls() as calls,
        ):
            result = dispatch.dispatch_pass(
                self.proj, lambda *_: None, now=self.tick(), config={}
            )
        self.assertEqual(result["entries"], (("a", "contended", "claimed-elsewhere"),))
        self.assertEqual(sum(c["call"] == "claim" for c in calls), 1)
        self.assertIn(
            "OperationalError",
            next(c for c in calls if c["call"] == "claim")["exception"],
        )
        self.assertIn(self.status()["a"]["state"], ("dispatched", "running"))

    def test_simultaneous_cli_passes_exit_zero(self):
        import io

        from shit import cli_dispatch

        for i in range(4):
            self.task(f"t{i}")
        barrier = threading.Barrier(2, timeout=30)
        seen = []
        lock = threading.Lock()

        def export(task, lease):
            with lock:
                seen.append(task)

        def invoke():
            out, err = io.StringIO(), io.StringIO()
            code = cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err)
            return code, out.getvalue(), err.getvalue()

        with (
            mock.patch.object(dispatch, "after_initial_status", barrier.wait),
            mock.patch.object(dispatch, "exporter_factory_hook", lambda p, d: export),
            record_claim_calls() as calls,
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            results = [
                future.result(timeout=60)
                for future in (pool.submit(invoke), pool.submit(invoke))
            ]
        self.assertEqual(
            [result[0] for result in results],
            [0, 0],
            msg=f"results={results!r} calls={calls!r}",
        )
        self.assertCountEqual(
            seen,
            [f"t{i}" for i in range(4)],
            msg=f"results={results!r} calls={calls!r}",
        )
        self.assertTrue(
            all("failed=0" in result[1] for result in results),
            msg=f"results={results!r} calls={calls!r}",
        )
        self.assertEqual(
            sum(result[1].count("contended claimed-elsewhere") for result in results),
            4,
            msg=f"results={results!r} calls={calls!r}",
        )

    def test_restrictive_umask_refuses_before_claim(self):
        import io
        import os

        from shit import cli_dispatch

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        folder = self.repo / ".shit/exports"
        out, err = io.StringIO(), io.StringIO()
        old = os.umask(0o277)
        try:
            code = cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err)
        finally:
            os.umask(old)
        self.assertEqual(code, 9)
        self.assertIn(
            "dispatch: the export directory is not private (chmod 700)", err.getvalue()
        )
        self.assertEqual(self.status()["a"]["state"], "ready")
        self.assertEqual(len(self.status()), 1)
        self.assertEqual(list(folder.iterdir()), [])

    def test_new_export_directory_does_not_change_mode_after_creation(self):
        import os

        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        with mock.patch.object(dispatch.os, "fchmod", wraps=os.fchmod) as chmod:
            dispatch.plan_exporter(self.proj, None)
        chmod.assert_not_called()

    def test_unwritable_export_directory_refused_before_claim(self):
        import io

        from shit import cli_dispatch

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        folder = self.repo / ".shit/exports"
        folder.mkdir(mode=0o700)
        for mode in (0o500, 0o400, 0o300, 0o100):
            with self.subTest(mode=mode):
                folder.chmod(mode)
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(
                    cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err), 9
                )
                self.assertIn(
                    "dispatch: the export directory is not private (chmod 700)",
                    err.getvalue(),
                )
                self.assertEqual(self.status()["a"]["state"], "ready")
                folder.chmod(0o700)
                self.assertEqual(list(folder.iterdir()), [])

    def test_busy_claim_exhaustion_exits_failed(self):
        import io

        from shit import cli_dispatch

        self.task("a")
        out, err = io.StringIO(), io.StringIO()
        original = dispatch.dispatch_pass
        sleeps = []

        def run_without_sleep(*args, **kwargs):
            return original(*args, **kwargs, sleep=sleeps.append)

        with (
            mock.patch.object(
                dispatch, "exporter_factory_hook", lambda p, d: lambda t, lease: None
            ),
            mock.patch.object(dispatch, "dispatch_pass", side_effect=run_without_sleep),
            mock.patch.object(
                store_queue,
                "claim",
                side_effect=sqlite3.OperationalError("database is locked"),
            ) as claim,
        ):
            code = cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err)
        self.assertEqual(code, 3)
        self.assertIn("a failed queue", out.getvalue())
        self.assertEqual(claim.call_count, 3)
        self.assertEqual(sleeps, [0.02, 0.04])
        self.assertEqual(self.status()["a"]["state"], "ready")

    def test_claim_error_keeps_ready_and_exits_failed(self):
        import io

        from shit import cli_dispatch

        self.task("a")
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(
                dispatch, "exporter_factory_hook", lambda p, d: lambda t, lease: None
            ),
            mock.patch.object(store_queue, "claim", side_effect=RuntimeError()),
        ):
            code = cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err)
        self.assertEqual(code, 3)
        self.assertIn("a failed queue", out.getvalue())
        self.assertEqual(self.status()["a"]["state"], "ready")

    def test_cli_exports_and_hides_title(self):
        import io

        from shit import cli_dispatch

        store_tasks.create_task(
            self.proj,
            task_id="a",
            title="SECRET hostile $(title)",
            summary="Summary",
            owner="human",
            actor="human",
            now=self.tick(),
        )
        store_queue.enqueue(self.proj, "a", "human", now=self.tick())
        self.task("b")
        seen = []
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(
            dispatch,
            "exporter_factory_hook",
            lambda p, d: lambda t, lease: seen.append(t),
        ):
            code = cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err)
            code2 = cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err)
        self.assertEqual((code, code2, seen), (0, 0, ["a", "b"]))
        self.assertIn(
            "exported=2 failed=0 held=0 held-for-capacity=0 contended=0 stopped-early=no reason=none untouched=0",
            out.getvalue(),
        )
        self.assertIn("a exported none", out.getvalue())
        self.assertNotIn("SECRET", out.getvalue() + err.getvalue())

    def test_dry_run_summary_matches_real_and_never_claims(self):
        import io

        from shit import cli_dispatch

        self.task("a")
        dry, real = io.StringIO(), io.StringIO()
        with mock.patch.object(
            store_queue, "claim", side_effect=AssertionError("contended")
        ) as claim:
            self.assertEqual(
                cli_dispatch.main(["--dry-run"], cwd=str(self.repo), stdout=dry), 0
            )
            claim.assert_not_called()
        with mock.patch.object(
            dispatch, "exporter_factory_hook", lambda p, d: lambda t, lease: None
        ):
            self.assertEqual(cli_dispatch.main([], cwd=str(self.repo), stdout=real), 0)
        dry_line, real_line = (
            dry.getvalue().splitlines()[0],
            real.getvalue().splitlines()[0],
        )
        for line in (dry_line, real_line):
            self.assertEqual(
                tuple(part.split("=", 1)[0] for part in line.split()), SUMMARY_KEYS
            )
            self.assertEqual(
                line,
                "exported=1 failed=0 held=0 held-for-capacity=0 contended=0 stopped-early=no reason=none untouched=0",
            )
        self.assertIn("a would-export none", dry.getvalue())

    def test_dry_run_read_only_and_reports_routing(self):
        import io

        from shit import cli_dispatch, store

        self.task("a")
        self.task("b")
        db = self.repo / ".shit" / store.DB_NAME
        before = (db.read_bytes(), db.stat().st_mtime_ns)
        out = io.StringIO()
        with mock.patch.object(
            store_queue, "claim", side_effect=AssertionError("mutation")
        ):
            code = cli_dispatch.main(
                ["--dry-run", "--limit", "1"], cwd=str(self.repo), stdout=out
            )
        self.assertEqual(code, 0)
        self.assertEqual((db.read_bytes(), db.stat().st_mtime_ns), before)
        self.assertIn("a would-export none", out.getvalue())
        self.assertIn("reason=item-limit untouched=1", out.getvalue())

    def test_dry_run_preserves_store_bytes(self):
        import io

        from shit import cli_dispatch, store

        self.task("a")
        db = self.repo / ".shit" / store.DB_NAME
        before = (db.read_bytes(), db.stat().st_mtime_ns)
        cli_dispatch.main(["--dry-run"], cwd=str(self.repo), stdout=io.StringIO())
        self.assertEqual((db.read_bytes(), db.stat().st_mtime_ns), before)

    def test_dry_run_reports_routing_refusal(self):
        import io

        from shit import cli_dispatch

        self.task("a")
        (self.repo / "config.toml").write_text(
            GOOD
            + '\n[dispatch]\ntask_class = "web-read"\n[routing]\nweb_read_roles = []\n',
            encoding="utf-8",
        )
        out = io.StringIO()
        self.assertEqual(
            cli_dispatch.main(["--dry-run"], cwd=str(self.repo), stdout=out), 0
        )
        self.assertIn("a would-hold routing-refused", out.getvalue())

    def test_cli_limits_failures_and_dry_run(self):
        import io

        from shit import cli_dispatch

        self.task("a")
        self.task("b")
        out, err = io.StringIO(), io.StringIO()

        def fail(task, lease):
            raise dispatch.PlanRefused("SECRET")

        with mock.patch.object(dispatch, "exporter_factory_hook", lambda p, d: fail):
            self.assertEqual(
                cli_dispatch.main(
                    ["--dry-run"], cwd=str(self.repo), stdout=out, stderr=err
                ),
                0,
            )
            self.assertEqual(self.status()["a"]["state"], "ready")
            self.assertEqual(
                cli_dispatch.main(
                    ["--limit", "1", "--max-seconds", "1"],
                    cwd=str(self.repo),
                    stdout=out,
                    stderr=err,
                ),
                3,
            )
            self.assertIn("a failed plan-refused", out.getvalue())
            self.assertIn("reason=item-limit untouched=1", out.getvalue())
            for args in (
                ["--limit", "0"],
                ["--limit", "1001"],
                ["--max-seconds", "3601"],
                ["--max-seconds", "-1"],
            ):
                self.assertEqual(
                    cli_dispatch.main(args, cwd=str(self.repo), stdout=out, stderr=err),
                    2,
                )
        self.assertNotIn("SECRET", out.getvalue() + err.getvalue())

    def test_cli_time_bound_help_and_placeholder(self):
        import contextlib
        import io

        from shit import cli, cli_dispatch

        self.task("a")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(dispatch.time, "monotonic", side_effect=[0, 2]):
            # The default clock is bound at definition; inject it explicitly at the seam.
            original = dispatch.dispatch_pass
            with (
                mock.patch.object(
                    dispatch,
                    "dispatch_pass",
                    side_effect=lambda *a, **kw: original(
                        *a, **kw, clock=iter([0, 2]).__next__
                    ),
                ),
                mock.patch.object(
                    dispatch, "exporter_factory_hook", lambda p, d: lambda *_: None
                ),
            ):
                self.assertEqual(
                    cli_dispatch.main(
                        ["--max-seconds", "1"],
                        cwd=str(self.repo),
                        stdout=out,
                        stderr=err,
                    ),
                    0,
                )
        self.assertIn("reason=time-limit untouched=1", out.getvalue())
        self.assertEqual(
            cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err), 9
        )
        self.assertEqual(self.status()["a"]["state"], "ready")
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["--help"]), 0)
        self.assertIn("dispatch", out.getvalue())


class PlanExporterTests(AdapterCase):
    def test_no_adapter_leaves_ready(self):
        import io

        from shit import cli_dispatch

        self.task("a")
        err = io.StringIO()
        self.assertEqual(cli_dispatch.main([], cwd=str(self.repo), stderr=err), 9)
        self.assertIn("dispatch: no adapter is configured", err.getvalue())
        self.assertEqual(self.status()["a"]["state"], "ready")
        self.assertFalse((self.repo / ".shit" / "exports").exists())

    def test_export_does_not_overwrite(self):
        import json

        from _helpers import BRIEF

        from shit import run

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit" / "briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)
        filename = export("a", {"generation": 1})
        path = self.repo / ".shit" / "exports" / filename
        before = path.read_bytes()
        self.assertEqual(
            json.loads(before),
            run.plan_data(run.resolve_plan(self.proj, "a", "prompt", []), self.repo),
        )
        with self.assertRaises(dispatch.PlanRefused):
            export("a", {"generation": 1})
        self.assertEqual(path.read_bytes(), before)

    def test_partial_write_fails_without_final_plan(self):
        import os

        from _helpers import BRIEF

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit" / "briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)

        def fail_write(task, lease):
            with mock.patch.object(os, "write", side_effect=OSError("failure")):
                return export(task, lease)

        result = dispatch.dispatch_pass(self.proj, fail_write, now=self.tick())
        self.assertEqual(result["entries"], (("a", "failed", "plan-refused"),))
        self.assertEqual(self.status()["a"]["state"], "failed")
        self.assertEqual(list((self.repo / ".shit" / "exports").iterdir()), [])

    def test_invalid_export_ids_refused_before_resolve(self):
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        export = dispatch.plan_exporter(self.proj, None)
        for task_id in ("a/b", "..", "-bad", "a b", "a\x00b"):
            with (
                self.subTest(task_id=task_id),
                mock.patch.object(
                    dispatch.run, "resolve_plan", side_effect=AssertionError("resolved")
                ),
                self.assertRaises(dispatch.PlanRefused),
            ):
                export(task_id, {"generation": 1})
        self.assertEqual(list((self.repo / ".shit" / "exports").iterdir()), [])

    def test_plan_modes_collisions_and_secret(self):
        import io
        import json
        import os

        from _helpers import BRIEF

        from shit import cli_dispatch

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "copilot"\n')
        (self.repo / ".shit" / "briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)
        folder = self.repo / ".shit" / "exports"
        with mock.patch.dict(
            os.environ,
            {"LANG": "recognizable-value", "EXAMPLE_SECRET": "recognizable-value"},
        ):
            for generation, mask in enumerate((0, 2, 0o22, 0o77), 1):
                previous = os.umask(mask)
                try:
                    name = export("a", {"generation": generation})
                finally:
                    os.umask(previous)
                path = folder / name
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertNotIn(b"recognizable-value", path.read_bytes())
                self.assertIn("LANG", json.loads(path.read_bytes())["environment"])
                before, mtime = path.read_bytes(), path.stat().st_mtime_ns
                with self.assertRaises(dispatch.PlanRefused):
                    export("a", {"generation": generation})
                self.assertEqual(
                    (path.read_bytes(), path.stat().st_mtime_ns), (before, mtime)
                )
                self.assertNotIn("recognizable-value", json.dumps(json.loads(before)))
                path.unlink()
            out, err = io.StringIO(), io.StringIO()
            cli_dispatch.main([], cwd=str(self.repo), stdout=out, stderr=err)
            self.assertNotIn("recognizable-value", out.getvalue() + err.getvalue())

    def test_preexisting_plan_and_symlink_fail_lease(self):
        from _helpers import BRIEF

        for task in ("a", "b"):
            self.task(task)
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit" / "briefs").mkdir()
        for task in ("a", "b"):
            self.proj.create_exclusive(f"briefs/{task}.md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)
        folder = self.repo / ".shit" / "exports"
        target = self.repo / "untouched"
        target.write_bytes(b"untouched")
        (folder / "a.json").write_bytes(b"original")
        (folder / "b.json").symlink_to(target)
        result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(
            result["entries"],
            (("a", "failed", "plan-exists"), ("b", "failed", "plan-exists")),
        )
        self.assertEqual(
            [self.status()[x]["state"] for x in ("a", "b")], ["failed", "failed"]
        )
        self.assertEqual((folder / "a.json").read_bytes(), b"original")
        self.assertEqual(target.read_bytes(), b"untouched")
        self.assertTrue((folder / "b.json").is_symlink())

    def test_directory_refusals_preserve_ready(self):
        import io
        import os

        from shit import cli_dispatch
        from shit.errors import ShitError

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        folder = self.repo / ".shit" / "exports"
        for kind in ("symlink", "file", "group", "world", "owner"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    folder.symlink_to(self.repo, target_is_directory=True)
                elif kind == "file":
                    folder.write_text("original")
                else:
                    folder.mkdir(mode=0o700)
                    if kind in ("group", "world"):
                        folder.chmod(0o720 if kind == "group" else 0o702)
                err = io.StringIO()
                # fstat is the ownership seam; the real directory remains on disk.
                real_fstat = os.fstat

                def foreign(fd, stat_fn=real_fstat):
                    info = stat_fn(fd)
                    if (
                        info.st_ino == folder.stat().st_ino
                        and info.st_dev == folder.stat().st_dev
                    ):
                        return mock.Mock(st_uid=os.getuid() + 1, st_mode=info.st_mode)
                    return info

                if kind == "owner":
                    with (
                        mock.patch.object(dispatch.os, "fstat", side_effect=foreign),
                        self.assertRaises(ShitError) as caught,
                    ):
                        dispatch.plan_exporter(self.proj, None)
                    self.assertEqual(caught.exception.code, 9)
                    self.assertEqual(
                        caught.exception.message,
                        "dispatch: the export directory is not usable",
                    )
                else:
                    self.assertEqual(
                        cli_dispatch.main([], cwd=str(self.repo), stderr=err), 9
                    )
                    self.assertIn(
                        (
                            "dispatch: the export directory is not private (chmod 700)"
                            if kind in ("group", "world")
                            else "dispatch: the export directory is not usable"
                        ),
                        err.getvalue(),
                    )
                self.assertEqual(self.status()["a"]["state"], "ready")
                if folder.is_symlink() or folder.is_file():
                    folder.unlink()
                else:
                    self.assertEqual(list(folder.iterdir()), [])
                    folder.rmdir()
        for path in (
            self.repo / "outside",
            self.repo / ".shit" / "missing" / "exports",
        ):
            with self.assertRaises(ShitError) as caught:
                dispatch.plan_exporter(self.proj, str(path))
            self.assertEqual(caught.exception.code, 9)
            self.assertEqual(
                caught.exception.message, "dispatch: the export directory is not usable"
            )
            self.assertFalse(path.exists())
        self.assertEqual(self.status()["a"]["state"], "ready")

    def test_hostile_brief_is_one_argument(self):
        import json

        from _helpers import BRIEF

        title = "-\"; $(touch marker) 'quoted'"
        store_tasks.create_task(
            self.proj,
            task_id="a",
            title=title,
            summary="Summary",
            owner="human",
            actor="human",
            now=self.tick(),
        )
        store_queue.enqueue(self.proj, "a", "human", now=self.tick())
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "copilot"\n')
        (self.repo / ".shit" / "briefs").mkdir()
        self.proj.create_exclusive(
            "briefs/a.md", BRIEF.replace("Do the thing.", title).encode()
        )
        export = dispatch.plan_exporter(self.proj, None)
        name = export("a", {"generation": 1})
        folder = self.repo / ".shit" / "exports"
        data = json.loads((folder / name).read_bytes())
        self.assertEqual(name, "a.json")
        self.assertEqual(sum(title in arg for arg in data["argv"]), 1)
        self.assertIn(title.encode(), data["argv"][-1].encode())
        self.assertEqual([p.name for p in folder.iterdir()], [name])
        self.assertFalse((self.repo / "marker").exists())

    def test_real_cli_export(self):
        import contextlib
        import importlib.util
        import io
        import os

        from _helpers import BRIEF

        from shit import cli

        self.proj.close()
        # Start from a separate uninitialized project, using the real CLI routes.
        import tempfile
        from pathlib import Path

        from _bootstrap import make_git_dir

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_git_dir(root / ".git")
            old = os.getcwd()
            os.chdir(root)
            self.addCleanup(os.chdir, old)

            def command(*args):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli.main(list(args))
                return code, out.getvalue(), err.getvalue()

            self.assertEqual(command("init")[0], 0)
            self.assertEqual(
                command(
                    "task",
                    "create",
                    "a",
                    "--title",
                    "Title",
                    "--summary",
                    "Summary",
                    "--owner",
                    "human",
                    "--actor",
                    "human",
                )[0],
                0,
            )
            self.assertEqual(command("queue", "enqueue", "a", "--actor", "human")[0], 0)
            code, _, err = command("dispatch")
            self.assertEqual(code, 9)
            self.assertIn("dispatch: no adapter is configured", err)
            self.assertIn("ready: 1", command("queue", "status")[1])
            (root / ".shit" / "briefs").mkdir()
            (root / ".shit" / "briefs" / "a.md").write_text(BRIEF)
            launcher_path = (
                Path(__file__).resolve().parents[1] / "tools" / "shit-launch.py"
            )
            spec = importlib.util.spec_from_file_location(
                "shit_launcher", launcher_path
            )
            launcher = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(launcher)
            for task, adapter in (("a", "prompt"), ("b", "codex")):
                if task == "b":
                    self.assertEqual(
                        command(
                            "task",
                            "create",
                            task,
                            "--title",
                            "Title",
                            "--summary",
                            "Summary",
                            "--owner",
                            "human",
                            "--actor",
                            "human",
                        )[0],
                        0,
                    )
                    self.assertEqual(
                        command("queue", "enqueue", task, "--actor", "human")[0], 0
                    )
                    (root / ".shit" / "briefs" / "b.md").write_text(BRIEF)
                (root / "config.toml").write_text(
                    GOOD + f'\n[run]\nadapter = "{adapter}"\n'
                )
                code, expected, _ = command("run", task, "--adapter", adapter, "--json")
                self.assertEqual(code, 0)
                code, out, err = command("dispatch")
                self.assertEqual(code, 0, (out, err))
                self.assertIn("exported=1", out)
                exported = root / ".shit" / "exports" / f"{task}.json"
                self.assertEqual(exported.stat().st_mode & 0o777, 0o600)
                before = exported.read_bytes()
                self.assertEqual(before, expected.encode("utf-8"))
                if adapter == "prompt":
                    with self.assertRaisesRegex(
                        launcher.Refusal, "plan-schema|argv-invalid"
                    ):
                        launcher.validate(before)
                else:
                    self.assertEqual(launcher.validate(before)["adapter"], adapter)
                self.assertIn("exported=0", command("dispatch")[1])
                self.assertEqual(before, exported.read_bytes())
            os.chdir(old)

    def test_export_directory_refused(self):
        import os

        from shit.errors import ShitError

        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        target = self.repo / ".shit" / "exports"
        target.symlink_to(self.repo / ".shit", target_is_directory=True)
        with self.assertRaises(ShitError):
            dispatch.plan_exporter(self.proj, None)
        target.unlink()
        target.mkdir(mode=0o777)
        os.chmod(target, 0o777)
        with self.assertRaises(ShitError):
            dispatch.plan_exporter(self.proj, None)


class RoundOneTests(AdapterCase):
    def test_real_export_uses_route_snapshot(self):
        import json

        from _helpers import BRIEF

        from shit import cli_dispatch

        self.task("a")
        (self.repo / ".shit" / "briefs").mkdir(exist_ok=True)
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        (self.repo / "config.toml").write_text(
            GOOD
            + '\n[run]\nadapter = "codex"\n[dispatch]\ntask_class = "adversarial-security-review"\n[routing]\nmodels = ["cyber-model-x"]\ncyber_model = "cyber-model-x"\n[routing.tasks.adversarial-security-review]\nmodels = ["cyber-model-x"]\n'
        )
        self.assertEqual(cli_dispatch.main([], cwd=str(self.repo)), 0)
        data = json.loads((self.repo / ".shit/exports/a.json").read_text())
        self.assertIn("cyber-model-x", data["argv"])

    def test_private_directory_mode(self):
        from shit.errors import ShitError

        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        folder = self.repo / ".shit/exports"
        folder.mkdir(mode=0o700)
        folder.chmod(0o755)
        with self.assertRaises(ShitError):
            dispatch.plan_exporter(self.proj, None)

    def test_post_link_fsync_keeps_running(self):
        import os

        from _helpers import BRIEF

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit" / "briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)
        real_link, real_fsync = os.link, os.fsync
        published = False

        def link(*args, **kwargs):
            nonlocal published
            real_link(*args, **kwargs)
            published = True

        def fsync(fd):
            if published:
                raise OSError("failure")
            return real_fsync(fd)

        with (
            mock.patch.object(os, "link", side_effect=link),
            mock.patch.object(os, "fsync", side_effect=fsync),
        ):
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["counts"]["exported"], 1)
        self.assertEqual(self.status()["a"]["state"], "running")
        self.assertTrue((self.repo / ".shit/exports/a.json").exists())

    def test_existing_plan_blocks_retry(self):
        from _helpers import BRIEF

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit" / "briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)
        folder = self.repo / ".shit/exports"
        (folder / "a.json").write_text("{}")
        result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "failed", "plan-exists"),))
        store_queue.retry_task(self.proj, "a", now=self.tick())
        result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "failed", "plan-exists"),))
        self.assertEqual([p.name for p in folder.iterdir()], ["a.json"])

    def test_multiple_providers_in_order(self):
        from shit import config

        for task in ("a", "b", "c"):
            self.task(task)
        policy = config.queue_providers(
            {"queue_providers": {"instances": ["p1", "p2"], "caps": {"p1": 1, "p2": 1}}}
        )
        result = dispatch.dispatch_pass(
            self.proj,
            lambda *_: None,
            now=self.tick(),
            config={},
            provider_policy=policy,
        )
        self.assertEqual(
            [entry[1] for entry in result["entries"]],
            ["exported", "exported", "held-for-capacity"],
        )
        self.assertEqual(result["reason"], "capacity")
        self.assertEqual(self.status()["c"]["state"], "ready")

    def test_snapshot_survives_configuration_edit(self):
        import json

        from _helpers import BRIEF

        from shit import cli_dispatch

        self.task("a")
        (self.repo / ".shit/briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        (self.repo / "config.toml").write_text(
            GOOD
            + '\n[run]\nadapter = "codex"\n[dispatch]\ntask_class = "adversarial-security-review"\n[routing]\nmodels = ["model-x"]\ncyber_model = "model-x"\n[routing.tasks.adversarial-security-review]\nmodels = ["model-x"]\n'
        )
        original = dispatch.config_mod.read_in

        def edited(project):
            result = original(project)
            (self.repo / "config.toml").write_text(
                GOOD + '\n[run]\nadapter = "prompt"\n'
            )
            return result

        with mock.patch.object(
            dispatch.config_mod, "read_in", side_effect=edited
        ) as read:
            self.assertEqual(cli_dispatch.main([], cwd=str(self.repo)), 0)
        self.assertGreaterEqual(read.call_count, 1)
        data = json.loads((self.repo / ".shit/exports/a.json").read_text())
        self.assertIn("model-x", data["argv"])
        self.assertEqual(data["adapter"], "codex")

    def test_unlink_failure_after_publication(self):
        import os

        from _helpers import BRIEF

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit/briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)
        unlink = os.unlink

        def fail_temp(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith(".plan-a-"):
                raise OSError("failure")
            return unlink(path, *args, **kwargs)

        with mock.patch.object(os, "unlink", side_effect=fail_temp):
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "exported", "a.json"),))
        self.assertEqual(self.status()["a"]["state"], "running")
        self.assertTrue((self.repo / ".shit/exports/a.json").exists())

    def test_temporary_plan_does_not_block_export(self):
        from _helpers import BRIEF

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit/briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)
        (self.repo / ".shit/exports" / (".plan-a-" + "a" * 32)).touch()
        result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "exported", "a.json"),))

    def test_directory_mode_matrix(self):
        import os

        from shit.errors import ShitError

        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        self.task("a")
        folder = self.repo / ".shit/exports"
        folder.mkdir()
        for mode in (0o755, 0o744, 0o711, 0o710, 0o701, 0o500, 0o400, 0o300, 0o100):
            folder.chmod(mode)
            with self.subTest(mode=mode), self.assertRaises(ShitError) as caught:
                dispatch.plan_exporter(self.proj, None)
            self.assertEqual(
                caught.exception.message,
                "dispatch: the export directory is not private (chmod 700)",
            )
            self.assertEqual(self.status()["a"]["state"], "ready")
            folder.chmod(0o700)
            self.assertEqual(list(folder.iterdir()), [])
        for mode in (0o700,):
            folder.chmod(mode)
            dispatch.plan_exporter(self.proj, None)
        folder.chmod(0o700)
        folder.rmdir()
        for mask in (0, 0o2, 0o22, 0o77):
            old = os.umask(mask)
            try:
                dispatch.plan_exporter(self.proj, None)
            finally:
                os.umask(old)
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            folder.rmdir()

    def test_second_generation_requires_archive(self):
        from _helpers import BRIEF

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit/briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)
        folder = self.repo / ".shit/exports"
        self.assertEqual(
            dispatch.dispatch_pass(self.proj, export, now=self.tick())["counts"][
                "exported"
            ],
            1,
        )
        first = folder / "a.json"
        before = (first.read_bytes(), first.stat().st_mtime_ns)
        store_queue.retry_task(self.proj, "a", now=self.tick(901))
        result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "failed", "plan-exists"),))
        self.assertEqual([p.name for p in folder.iterdir()], ["a.json"])
        self.assertEqual((first.read_bytes(), first.stat().st_mtime_ns), before)
        first.rename(self.repo / "archived.json")
        store_queue.retry_task(self.proj, "a", now=self.tick())
        result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "exported", "a.json"),))


class RoundTwoTests(AdapterCase):
    def setup_export(self):
        from _helpers import BRIEF

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit/briefs").mkdir()
        self.proj.create_exclusive("briefs/a.md", BRIEF.encode())
        return dispatch.plan_exporter(self.proj, None)

    def test_directory_fstat_failure_closes_descriptor(self):
        import os

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        original = os.fstat
        opened = []
        real_open = os.open

        def record_open(path, *args, **kwargs):
            fd = real_open(path, *args, **kwargs)
            if path == "exports":
                opened.append(fd)
            return fd

        def fail(fd):
            if fd in opened:
                raise OSError()
            return original(fd)

        with (
            mock.patch.object(dispatch.os, "open", side_effect=record_open),
            mock.patch.object(dispatch.os, "fstat", side_effect=fail),
            self.assertRaises(dispatch.ShitError),
        ):
            dispatch.plan_exporter(self.proj, None)
        self.assertTrue(opened)
        with self.assertRaises(OSError):
            original(opened[-1])

    def test_directory_capacity_preflight(self):
        import os

        self.task("a")
        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        real = os.statvfs
        for flags, available in ((os.ST_RDONLY, 1), (0, 0)):
            with self.subTest(flags=flags, available=available):
                fake = mock.Mock(f_flag=flags, f_bavail=available)
                with (
                    mock.patch.object(dispatch.os, "statvfs", return_value=fake),
                    self.assertRaisesRegex(dispatch.ShitError, "cannot accept files"),
                ):
                    dispatch.plan_exporter(self.proj, None)
                self.assertEqual(self.status()["a"]["state"], "ready")
        with mock.patch.object(dispatch.os, "statvfs", wraps=real):
            dispatch.plan_exporter(self.proj, None)

    def test_named_early_failures_remove_temporary(self):
        import os

        export = self.setup_export()
        folder = self.repo / ".shit/exports"
        for name in ("write", "fsync", "fchmod"):
            with self.subTest(name=name):
                original = getattr(os, name)
                failed = [False]

                def fail_once(*args, _failed=failed, _original=original, **kwargs):
                    if not _failed[0]:
                        _failed[0] = True
                        raise OSError()
                    return _original(*args, **kwargs)

                def guarded_export(*args, _name=name, _fail=fail_once):
                    with mock.patch.object(dispatch.os, _name, side_effect=_fail):
                        return export(*args)

                with mock.patch.object(dispatch, "_force_named_plan", True):
                    result = dispatch.dispatch_pass(
                        self.proj, guarded_export, now=self.tick()
                    )
                self.assertEqual(result["entries"], (("a", "failed", "plan-refused"),))
                self.assertEqual(list(folder.iterdir()), [])
                if name != "fchmod":
                    store_queue.retry_task(self.proj, "a", now=self.tick())

    def test_unnamed_plan_has_no_temporary_name(self):
        import stat

        export = self.setup_export()
        folder = self.repo / ".shit/exports"
        seen = []
        with mock.patch.object(
            dispatch, "before_plan_link", lambda: seen.extend(folder.iterdir())
        ):
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(seen, [])
        self.assertEqual(result["counts"]["exported"], 1)
        path = folder / "a.json"
        self.assertTrue(stat.S_ISREG(path.stat().st_mode))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertTrue(path.read_bytes().endswith(b"\n"))

    def check_named_substitution(self, kind):
        import os

        export = self.setup_export()
        folder = self.repo / ".shit/exports"
        target = self.repo / "target"
        target.write_bytes(b"substitute")

        real_link = os.link

        def replace():
            temporary = next(folder.glob(".plan-*"))
            temporary.unlink()
            if kind == "regular":
                temporary.write_bytes(b"substitute")
            elif kind == "symlink":
                temporary.symlink_to(target)
            elif kind == "hardlink":
                real_link(target, temporary)
            else:
                temporary.mkdir()

        with (
            mock.patch.object(dispatch, "_force_named_plan", True, create=True),
            mock.patch.object(dispatch, "before_plan_link", replace),
            mock.patch.object(dispatch.os, "link", wraps=os.link) as link,
        ):
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        link.assert_not_called()
        self.assertEqual(result["entries"], (("a", "failed", "plan-refused"),))
        self.assertFalse(os.path.lexists(folder / "a.json"))
        self.assertEqual(target.read_bytes(), b"substitute")
        self.assertEqual(len(list(folder.glob(".plan-*"))), 1)
        self.assertEqual(self.status()["a"]["state"], "failed")

    def test_named_regular_substitution_refused(self):
        self.check_named_substitution("regular")

    def test_named_symlink_substitution_refused(self):
        self.check_named_substitution("symlink")

    def test_named_hardlink_substitution_refused(self):
        self.check_named_substitution("hardlink")

    def test_named_directory_substitution_refused(self):
        self.check_named_substitution("directory")

    def test_named_corruption_refused(self):
        export = self.setup_export()
        folder = self.repo / ".shit/exports"

        def corrupt():
            with (folder / "a.json").open("ab") as stream:
                stream.write(b"corrupt")

        with (
            mock.patch.object(dispatch, "_force_named_plan", True),
            mock.patch.object(dispatch, "after_plan_link", corrupt),
        ):
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "failed", "plan-refused"),))
        self.assertFalse((folder / "a.json").exists())
        self.assertEqual(self.status()["a"]["state"], "failed")

    def test_named_final_symlink_substitution_refused(self):
        import os

        export = self.setup_export()
        folder = self.repo / ".shit/exports"
        target = self.repo / "target"
        target.write_bytes(b"substitute")

        def replace():
            (folder / "a.json").unlink()
            (folder / "a.json").symlink_to(target)
            opened.reset_mock()

        with (
            mock.patch.object(dispatch, "_force_named_plan", True),
            mock.patch.object(dispatch, "after_plan_link", replace),
            mock.patch.object(dispatch.os, "open", wraps=os.open) as opened,
        ):
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertFalse(
            any(call.args[0] == "a.json" for call in opened.call_args_list)
        )
        self.assertEqual(result["entries"], (("a", "failed", "plan-refused"),))
        self.assertTrue((folder / "a.json").is_symlink())
        self.assertEqual(target.read_bytes(), b"substitute")
        self.assertEqual(self.status()["a"]["state"], "failed")

    def test_tmpfile_errors_choose_fallback_only_when_unsupported(self):
        import errno
        import os

        for error in (
            errno.EOPNOTSUPP,
            errno.EINVAL,
            errno.EISDIR,
            errno.ENOENT,
            errno.EACCES,
        ):
            with self.subTest(error=error):
                # Each pass needs an independent task and exporter.
                task_id = "t" + str(error)
                self.task(task_id)

        (self.repo / "config.toml").write_text(GOOD + '\n[run]\nadapter = "prompt"\n')
        (self.repo / ".shit/briefs").mkdir()
        from _helpers import BRIEF

        for error in (
            errno.EOPNOTSUPP,
            errno.EINVAL,
            errno.EISDIR,
            errno.ENOENT,
            errno.EACCES,
        ):
            task_id = "t" + str(error)
            self.proj.create_exclusive("briefs/" + task_id + ".md", BRIEF.encode())
        export = dispatch.plan_exporter(self.proj, None)
        real_open = os.open
        current = [None]

        def fake_open(path, flags, *args, **kwargs):
            if flags & os.O_TMPFILE == os.O_TMPFILE:
                raise OSError(current[0], "test")
            return real_open(path, flags, *args, **kwargs)

        for error in (
            errno.EOPNOTSUPP,
            errno.EINVAL,
            errno.EISDIR,
            errno.ENOENT,
            errno.EACCES,
        ):
            current[0] = error
            with mock.patch.object(dispatch.os, "open", side_effect=fake_open):
                task_id = "t" + str(error)
                if error == errno.EACCES:
                    with self.assertRaises(dispatch.PlanRefused):
                        export(task_id, {"generation": 1})
                else:
                    self.assertEqual(
                        export(task_id, {"generation": 1}), task_id + ".json"
                    )

    def test_final_replacement_survives(self):
        import os

        export = self.setup_export()
        folder = self.repo / ".shit/exports"
        victim = self.repo / "victim"
        victim.write_bytes(b"victim bytes")

        def replace():
            os.replace(victim, folder / "a.json")

        with mock.patch.object(dispatch, "after_plan_link", replace):
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "failed", "plan-refused"),))
        self.assertEqual((folder / "a.json").read_bytes(), b"victim bytes")
        self.assertEqual(
            result["cause"],
            "dispatch: the plan name was replaced by another object; left in place",
        )

    def test_final_directory_replacement_survives(self):
        export = self.setup_export()
        folder = self.repo / ".shit/exports"

        def replace():
            (folder / "a.json").unlink()
            (folder / "a.json").mkdir()

        with mock.patch.object(dispatch, "after_plan_link", replace):
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "failed", "plan-refused"),))
        self.assertTrue((folder / "a.json").is_dir())

    def test_verified_written_descriptor_close_failure(self):
        import os

        export = self.setup_export()
        real_open, real_close = os.open, os.close
        written = [None]
        published = [False]

        def opening(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if flags & os.O_WRONLY and (
                flags & os.O_CREAT or flags & os.O_TMPFILE == os.O_TMPFILE
            ):
                written[0] = fd
            return fd

        def closing(fd):
            if fd == written[0] and published[0]:
                written[0] = None
                real_close(fd)
                raise OSError("close")
            return real_close(fd)

        def after():
            published[0] = True

        with (
            mock.patch.object(dispatch.os, "open", side_effect=opening),
            mock.patch.object(dispatch.os, "close", side_effect=closing),
            mock.patch.object(dispatch, "after_plan_link", after),
        ):
            result = dispatch.dispatch_pass(self.proj, export, now=self.tick())
        self.assertEqual(result["entries"], (("a", "exported", "a.json"),))
        self.assertEqual(self.status()["a"]["state"], "running")

    def test_link_enoent_falls_back_and_eacces_refuses(self):
        import errno
        import os

        export = self.setup_export()
        real_link = os.link
        errors = [errno.ENOENT, errno.EACCES]
        for error in errors:

            def linking(source, *args, error=error, **kwargs):
                if str(source).startswith("/proc/"):
                    raise OSError(error, "test")
                return real_link(source, *args, **kwargs)

            with mock.patch.object(dispatch.os, "link", side_effect=linking):
                if error == errno.ENOENT:
                    self.assertEqual(export("a", {"generation": 1}), "a.json")
                    (self.repo / ".shit/exports/a.json").unlink()
                else:
                    with self.assertRaises(dispatch.PlanRefused):
                        export("a", {"generation": 1})

    def test_named_verified_descriptor_close_failure(self):
        with mock.patch.object(dispatch, "_force_named_plan", True):
            self.test_verified_written_descriptor_close_failure()

    def test_named_modes_and_bytes(self):
        import json
        import os
        import stat

        export = self.setup_export()
        expected = (
            json.dumps(
                dispatch.run.plan_data(
                    dispatch.run.resolve_plan(self.proj, "a", "prompt", []), self.repo
                ),
                ensure_ascii=False,
            ).encode()
            + b"\n"
        )
        path = self.repo / ".shit/exports/a.json"
        for mask in (0o000, 0o002, 0o022, 0o077):
            old = os.umask(mask)
            try:
                with mock.patch.object(dispatch, "_force_named_plan", True):
                    self.assertEqual(export("a", {"generation": 1}), "a.json")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(path.read_bytes(), expected)
                path.unlink()
            finally:
                os.umask(old)

    def test_concurrent_generations_publish_one_plan(self):
        export = self.setup_export()
        barrier = threading.Barrier(2, timeout=10)

        def invoke(generation):
            try:
                return export("a", {"generation": generation})
            except dispatch.PlanRefused as exc:
                return str(exc)

        with (
            mock.patch.object(dispatch, "before_plan_link", barrier.wait),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            results = list(pool.map(invoke, (1, 2)))
        self.assertCountEqual(results, ["a.json", "plan-exists"])
        self.assertEqual(
            sorted(p.name for p in (self.repo / ".shit/exports").iterdir()), ["a.json"]
        )

    def test_export_expiry_reports_lease_lost(self):
        export = self.setup_export()

        def delayed(*args):
            result = export(*args)
            self.clock += 901
            return result

        result = dispatch.dispatch_pass(self.proj, delayed, now=self.tick)
        self.assertEqual(result["entries"], (("a", "failed", "lease-lost"),))
        self.assertTrue((self.repo / ".shit/exports/a.json").exists())

    def test_overlap_retry_generations(self):
        export = self.setup_export()
        barrier = threading.Barrier(2, timeout=20)
        reached = threading.Event()

        def hook():
            reached.set()
            barrier.wait()

        with (
            mock.patch.object(dispatch, "before_plan_link", hook),
            record_claim_calls() as calls,
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            first = pool.submit(
                dispatch.dispatch_pass, self.proj, export, now=self.tick()
            )
            self.assertTrue(reached.wait(10))
            store_queue.retry_task(self.proj, "a", now=self.tick(901))
            second = pool.submit(
                dispatch.dispatch_pass, self.proj, export, now=self.tick()
            )
            results = [first.result(), second.result()]
        message = f"results={results!r} calls={calls!r}"
        self.assertEqual(
            sorted(p.name for p in (self.repo / ".shit/exports").iterdir()),
            ["a.json"],
            msg=message,
        )
        self.assertEqual(
            self.status()["a"]["state"],
            "failed" if results[1]["counts"]["failed"] else "running",
            msg=message,
        )
        self.assertEqual(
            sum(r["counts"]["exported"] for r in results),
            int(results[1]["counts"]["exported"]),
            msg=message,
        )

    def test_verification_survives_concurrent_newer_queue_event(self):
        self.task("a")
        self.task("b", enqueue=False)
        original = store_queue.lease

        def competing_write(project, task_id, **options):
            if not written:
                written.append(True)
                store_queue.enqueue(project, "b", "human", now=self.tick(2))
            return original(project, task_id, **options)

        written = []

        with mock.patch.object(store_queue, "lease", side_effect=competing_write):
            result = dispatch.dispatch_pass(self.proj, lambda *_: None, now=self.tick)
        self.assertEqual(result["entries"], (("a", "exported", None),))

    def test_lease_clock_jump_table(self):
        from test_store_queue_adapter import at

        duration = 120
        for jump in (1, 2, 5, duration - 1, duration):
            task = f"jump{jump}"
            self.task(task)
            start = self.clock + 10
            request = {
                "task_id": task,
                "step": "draft",
                "worker": "w1",
                "worker_kind": "human",
            }
            lease = store_queue.claim(
                self.proj,
                request,
                now=at(start),
                config={"lease_ttl_seconds": duration},
            )
            store_queue.start(self.proj, self.present(lease), now=at(start))
            with self.assertRaises(dispatch.ShitError):
                store_queue.claim(
                    self.proj,
                    request,
                    now=at(start + jump),
                    config={"lease_ttl_seconds": duration},
                )
            current = store_queue.lease(self.proj, task, now=at(start + jump))
            self.assertEqual(lease["expires_at"], at(start + duration))
            self.assertEqual(
                current["state"], "failed" if jump == duration else "running"
            )
            self.assertEqual(current["lease"] is None, jump == duration)
            self.clock = start + jump + 1
            print(
                f"jump={jump} lease_seconds={duration} expiry={lease['expires_at']} state={current['state']}"
            )

    def test_later_claim_uses_fresh_time(self):
        self.task("a")
        self.task("b")
        leases = []

        def export(task, lease):
            leases.append(lease)
            self.clock += 30

        result = dispatch.dispatch_pass(self.proj, export, now=self.tick)
        self.assertEqual(result["counts"]["exported"], 2)
        self.assertGreater(leases[1]["claimed_at"], leases[0]["claimed_at"])
        self.assertGreater(leases[1]["expires_at"], leases[0]["expires_at"])


class BatchTwoTests(AdapterCase):
    def make_task(self, name, text=None):
        from _helpers import BRIEF

        self.task(name)
        (self.repo / ".shit" / "briefs").mkdir(exist_ok=True)
        self.proj.create_exclusive(
            f"briefs/{name}.md", (BRIEF if text is None else text).encode()
        )

    def test_omitted_policy_uses_snapshot(self):
        for name in ("a", "b"):
            self.make_task(name)
        settings = {"queue_providers": {"instances": ["p"], "caps": {"p": 1}}}
        result = dispatch.dispatch_pass(
            self.proj, lambda *_: None, now=self.tick(), config=settings
        )
        self.assertEqual(result["entries"][0][1], "exported")
        self.assertEqual(result["entries"][1][1], "held-for-capacity")

    def test_web_role_and_model_before_start(self):
        from _helpers import BRIEF

        self.make_task("a", BRIEF.replace("role: implementer", "role: researcher"))
        settings = {
            "dispatch": {"task_class": "web-read"},
            "routing": {"web_read_roles": ["researcher"]},
        }
        result = dispatch.dispatch_pass(
            self.proj, lambda *_: None, now=self.tick(), config=settings
        )
        self.assertEqual(result["entries"][0][1], "exported")

    def test_unconfirmed_hold_counts_capacity(self):
        for name in ("a", "b"):
            self.make_task(name)
        settings = {
            "dispatch": {"task_class": "web-read"},
            "routing": {"web_read_roles": []},
        }
        with mock.patch.object(store_queue, "hold", side_effect=RuntimeError()):
            result = dispatch.dispatch_pass(
                self.proj, lambda *_: None, now=self.tick(), config=settings, capacity=1
            )
        self.assertEqual(result["entries"], (("a", "failed", "queue-unconfirmed"),))
        self.assertEqual(result["reason"], "capacity")

    def test_invalid_brief_fails_before_start(self):
        self.make_task("a", "role: invalid\n")
        with mock.patch.object(store_queue, "start") as start:
            result = dispatch.dispatch_pass(
                self.proj, lambda *_: None, now=self.tick(), config={}
            )
        self.assertEqual(result["entries"], (("a", "failed", "brief-invalid"),))
        start.assert_not_called()

    def test_unreadable_brief_defers_to_exporter(self):
        self.task("a")
        with mock.patch.object(self.proj, "read", side_effect=OSError()):
            result = dispatch.dispatch_pass(
                self.proj, lambda *_: None, now=self.tick(), config={}
            )
        self.assertEqual(result["counts"]["exported"], 1)

    def test_named_model_mismatch_refused_before_start(self):
        from _helpers import BRIEF

        self.make_task("a", BRIEF + "model: model-b\n")
        settings = {
            "routing": {
                "tasks": {"implementer-well-specified": {"models": ["model-a"]}}
            }
        }
        with mock.patch.object(store_queue, "start") as start:
            result = dispatch.dispatch_pass(
                self.proj, lambda *_: None, now=self.tick(), config=settings
            )
        self.assertEqual(result["entries"], (("a", "held", "routing-refused"),))
        start.assert_not_called()


class ConfiguredPassTests(AdapterCase):
    def test_real_config_report_fallback(self):
        for index in range(15):
            self.task(f"t{index}")
        (self.repo / "config.toml").write_text(
            GOOD + "\n[dispatch]\non_report = true\n"
        )
        result = dispatch.run_configured_pass(
            self.proj, trigger="report", exporter=lambda *_: None, now=self.tick
        )
        self.assertEqual(result["counts"]["exported"], 10)
        self.assertEqual(result["reason"], "item-limit")

    def test_queue_precondition_has_queue_origin(self):
        from shit.errors import PRECONDITION, ShitError

        with (
            mock.patch.object(
                dispatch.store_queue, "status", side_effect=ShitError(PRECONDITION)
            ),
            self.assertRaises(ShitError) as error,
        ):
            dispatch.run_configured_pass(
                self.proj, trigger="report", exporter=lambda *_: None, now=self.tick
            )
        self.assertEqual(error.exception.cause, "queue")

    def test_real_config_limit_and_ceiling(self):
        for index in range(15):
            self.task(f"bound{index}")
        config_path = self.repo / "config.toml"
        config_path.write_text(GOOD + "\n[dispatch]\nlimit = 3\n")
        result = dispatch.run_configured_pass(
            self.proj, trigger="report", exporter=lambda *_: None, now=self.tick
        )
        self.assertEqual(result["counts"]["exported"], 3)
        self.assertEqual(result["reason"], "item-limit")
        config_path.write_text(GOOD + "\n[dispatch]\nlimit = 1001\n")
        with self.assertRaises(dispatch.ContractError):
            dispatch.run_configured_pass(
                self.proj, trigger="report", exporter=lambda *_: None, now=self.tick
            )

    def test_real_config_cli_default(self):
        for index in range(15):
            self.task(f"cli{index}")
        (self.repo / "config.toml").write_text(GOOD + "\n[dispatch]\n")
        result = dispatch.run_configured_pass(
            self.proj, trigger="cli", exporter=lambda *_: None, now=self.tick
        )
        self.assertEqual(result["counts"]["exported"], 15)

    def test_single_call_site(self):
        import ast
        from pathlib import Path

        sites = []
        for path in Path(dispatch.__file__).parent.glob("*.py"):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and (
                    isinstance(node.func, ast.Name)
                    and node.func.id == "dispatch_pass"
                    or isinstance(node.func, ast.Attribute)
                    and node.func.attr == "dispatch_pass"
                ):
                    sites.append(path.name)
        self.assertEqual(sites, ["dispatch.py"])

    def test_entry_points_share_configured_pass(self):
        import io

        from shit import cli_dispatch, cli_tasks

        self.task("a")
        self.task("b")
        (self.repo / "config.toml").write_text(
            GOOD
            + "\n[dispatch]\non_report = true\nlimit = 1\n[idle]\ndispatch = true\n"
        )
        with (
            mock.patch.object(
                dispatch, "run_configured_pass", wraps=dispatch.run_configured_pass
            ) as run,
            mock.patch.object(
                dispatch,
                "exporter_factory_hook",
                lambda *_: mock.Mock(side_effect=RuntimeError()),
            ),
        ):
            self.assertEqual(
                cli_dispatch.main(
                    ["--dry-run"], cwd=str(self.repo), stdout=io.StringIO()
                ),
                0,
            )
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.kwargs["trigger"], "cli")
            run.reset_mock()
            args = [
                "report",
                "add",
                "a",
                "r1",
                "--outcome",
                "success",
                "--summary",
                "done",
                "--actor",
                "human",
            ]
            self.assertEqual(
                cli_tasks.main(args, cwd=str(self.repo), stdout=io.StringIO()), 0
            )
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.kwargs["trigger"], "report")
            run.reset_mock()
            self.assertEqual(
                cli_tasks.main(
                    ["idle", "check"], cwd=str(self.repo), stdout=io.StringIO()
                ),
                0,
            )
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.kwargs["trigger"], "idle")

    def test_trigger_and_configured_bounds(self):
        with self.assertRaises(ValueError):
            dispatch.run_configured_pass(self.proj, trigger="invalid")
        settings = {"dispatch": {"limit": 2, "max_seconds": 3}}
        with (
            mock.patch.object(
                dispatch.config_mod, "read_in", return_value=settings
            ) as read,
            mock.patch.object(
                dispatch, "dispatch_pass", return_value="summary"
            ) as call,
        ):
            for trigger in ("cli", "report", "idle"):
                self.assertEqual(
                    dispatch.run_configured_pass(
                        self.proj,
                        trigger=trigger,
                        limit=99,
                        max_seconds=99,
                        exporter=lambda *_: None,
                        now=self.tick(),
                    ),
                    "summary",
                )
            self.assertEqual(read.call_count, 3)
            self.assertEqual(call.call_count, 3)
            self.assertEqual(call.call_args.kwargs["limit"], 2)
            self.assertEqual(call.call_args.kwargs["max_seconds"], 3)

    def test_cli_golden_output(self):
        import io

        from shit import cli_dispatch

        for name in ("a", "b", "c"):
            self.task(name)
        header = "exported=3 failed=0 held=0 held-for-capacity=0 contended=0 stopped-early=no reason=none untouched=0\n"
        for dry in (True, False):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(
                dispatch, "exporter_factory_hook", lambda *_: lambda *_: None
            ):
                code = cli_dispatch.main(
                    ["--dry-run"] if dry else [],
                    cwd=str(self.repo),
                    stdout=out,
                    stderr=err,
                )
            self.assertEqual(code, 0)
            verb = "would-export" if dry else "exported"
            self.assertEqual(
                out.getvalue(),
                header + "".join(f"{name} {verb} none\n" for name in ("a", "b", "c")),
            )
            self.assertEqual(err.getvalue(), "")


class ReportDispatchTests(AdapterCase):
    def _failure_matrix(self, origin, bounds=None):
        import io
        import json
        import shutil
        from contextlib import nullcontext
        from datetime import datetime

        from shit import cli_tasks
        from shit.errors import PRECONDITION, ShitError

        self.task("a")
        clock_patch = mock.patch(
            "shit.commands._now", return_value="2026-11-27T11:00:00Z"
        )
        clock_patch.start()
        self.addCleanup(clock_patch.stop)
        cfg = GOOD + '\n[run]\nadapter = "codex"\n[dispatch]\non_report = true\n'
        (self.repo / "config.toml").write_text(cfg)
        baseline = self.repo.parent / "baseline"
        shutil.copytree(self.repo, baseline)
        args = [
            "report",
            "add",
            "a",
            "r1",
            "--outcome",
            "success",
            "--summary",
            "done",
            "--actor",
            "human",
        ]
        out, err = io.StringIO(), io.StringIO()
        before = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        code = cli_tasks.main(
            args + ["--no-dispatch"], cwd=str(baseline), stdout=out, stderr=err
        )
        baseline_after = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        expected, expected_err = out.getvalue(), err.getvalue()
        if origin == "exporter-unavailable":
            exports = self.repo / ".shit" / "exports"
            exports.mkdir(mode=0o700)
            exports.chmod(0o755)
        original_pass = dispatch.run_configured_pass

        def invalid_config(*args, **kwargs):
            (self.repo / "config.toml").write_text(cfg + "invalid_key = true\n")
            return original_pass(*args, **kwargs)

        patches = {
            "config-invalid": mock.patch.object(
                dispatch, "run_configured_pass", side_effect=invalid_config
            ),
            "queue-error": mock.patch.object(
                store_queue,
                "status",
                side_effect=ShitError(PRECONDITION, "private exception"),
            ),
            "internal": mock.patch.object(
                dispatch, "dispatch_pass", side_effect=RuntimeError("private exception")
            ),
        }
        out, err = io.StringIO(), io.StringIO()
        with patches.get(origin, nullcontext()):
            actual_before = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            actual_code = cli_tasks.main(
                args, cwd=str(self.repo), stdout=out, stderr=err
            )
            after = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        text = out.getvalue()
        primary, line = text.rsplit("dispatch (report): ", 1)
        expected_record, actual_record = json.loads(expected), json.loads(primary)
        # Each independent write reads the clock under its own lock.
        for record, lower, upper in (
            (expected_record, before, baseline_after),
            (actual_record, actual_before, after),
        ):
            if bounds is not None:
                lower, upper = bounds
            stamp = record.pop("created_at")
            self.assertLessEqual(lower, stamp)
            self.assertLessEqual(stamp, upper)
        self.assertEqual(
            (actual_code, actual_record, err.getvalue()),
            (code, expected_record, expected_err),
        )
        self.assertEqual(line, f"not run (reason {origin})\n")
        self.assertNotIn("private exception", text + err.getvalue())

    def test_report_queue_error(self):
        self._failure_matrix("queue-error")

    def test_report_exporter_unavailable(self):
        self._failure_matrix("exporter-unavailable")

    def test_report_config_invalid(self):
        self._failure_matrix("config-invalid")

    def test_report_internal(self):
        self._failure_matrix("internal")

    def test_report_internal_across_second_boundary(self):
        with mock.patch(
            "shit.store_tasks._now",
            side_effect=["2026-11-27T11:00:00Z", "2026-11-27T11:00:01Z"],
        ):
            self._failure_matrix(
                "internal", ("2026-11-27T11:00:00Z", "2026-11-27T11:00:01Z")
            )

    def test_real_cli_report_fanout_plans(self):
        import os
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        from _bootstrap import make_git_dir
        from _helpers import BRIEF

        from shit.project import Project

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_git_dir(root / ".git")
            old = os.getcwd()
            os.chdir(root)
            try:

                def command(*args):
                    env = os.environ.copy()
                    env["PYTHONPATH"] = str(
                        Path(dispatch.__file__).resolve().parent.parent
                    )
                    result = subprocess.run(
                        [sys.executable, "-m", "shit", *args],
                        cwd=root,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
                    return result.returncode, result.stdout, result.stderr

                self.assertEqual(command("init")[0], 0)
                for task in ("a", "b"):
                    self.assertEqual(
                        command(
                            "task",
                            "create",
                            task,
                            "--title",
                            "Title",
                            "--summary",
                            "Summary",
                            "--owner",
                            "human",
                            "--actor",
                            "human",
                        )[0],
                        0,
                    )
                project = Project.open(root)
                try:
                    store_queue.add_edge(project, "b", "a", "draft", "human")
                finally:
                    project.close()
                for task in ("a", "b"):
                    self.assertEqual(
                        command("queue", "enqueue", task, "--actor", "human")[0], 0
                    )
                self.assertIn("ready: 1", command("queue", "status")[1])
                self.assertIn("waiting: 1", command("queue", "status")[1])
                (root / "config.toml").write_text(
                    GOOD + '\n[run]\nadapter = "codex"\n[dispatch]\non_report = true\n'
                )
                briefs = root / ".shit" / "briefs"
                briefs.mkdir()
                for task in ("a", "b"):
                    (briefs / (task + ".md")).write_text(BRIEF)
                self.assertEqual(command("dispatch")[0], 0)
                exports = root / ".shit" / "exports"
                first = (exports / "a.json").read_bytes()
                code, out, err = command(
                    "report",
                    "add",
                    "a",
                    "r1",
                    "--outcome",
                    "success",
                    "--summary",
                    "done",
                    "--actor",
                    "human",
                )
                self.assertEqual((code, err), (0, ""))
                self.assertIn("dispatch (report): exported=1", out)
                self.assertEqual(
                    sorted(p.name for p in exports.iterdir()), ["a.json", "b.json"]
                )
                self.assertEqual((exports / "a.json").read_bytes(), first)
                self.assertEqual((exports / "b.json").stat().st_mode & 0o777, 0o600)
            finally:
                os.chdir(old)

    def test_report_fanout_dispatches_waiting_tasks(self):
        import io

        from shit import cli_tasks

        self.task("a", enqueue=False)
        for name in ("b", "c"):
            self.task(name, enqueue=False)
            store_queue.add_edge(
                self.proj, name, "a", "draft", "human", now=self.tick()
            )
            store_queue.enqueue(self.proj, name, "human", now=self.tick())
        (self.repo / "config.toml").write_text(
            GOOD + "\n[dispatch]\non_report = true\n"
        )
        exported = []
        out = io.StringIO()
        with mock.patch.object(
            dispatch,
            "exporter_factory_hook",
            lambda p, d: lambda task, lease: exported.append(task),
        ):
            code = cli_tasks.main(
                [
                    "report",
                    "add",
                    "a",
                    "r1",
                    "--outcome",
                    "success",
                    "--summary",
                    "done",
                    "--actor",
                    "human",
                ],
                cwd=str(self.repo),
                stdout=out,
            )
        self.assertEqual(code, 0)
        self.assertEqual(exported, ["b", "c"])
        self.assertIn("dispatch (report): exported=2", out.getvalue())

    def test_report_opt_in_bounds_and_errors(self):
        import io

        from shit import cli_tasks, config

        for name in ("a", "b", "c"):
            self.task(name)
        args = [
            "report",
            "add",
            "a",
            "r1",
            "--outcome",
            "success",
            "--summary",
            "done",
            "--actor",
            "human",
        ]
        out = io.StringIO()
        exported = []
        with mock.patch.object(
            dispatch,
            "exporter_factory_hook",
            lambda p, d: lambda task, lease: exported.append(task),
        ):
            self.assertEqual(cli_tasks.main(args, cwd=str(self.repo), stdout=out), 0)
        self.assertEqual(exported, [])
        self.assertNotIn("dispatch (report)", out.getvalue())
        (self.repo / "config.toml").write_text(
            GOOD + "\n[dispatch]\non_report = true\nlimit = 1\n"
        )
        out = io.StringIO()
        with mock.patch.object(
            dispatch,
            "exporter_factory_hook",
            lambda p, d: lambda task, lease: exported.append(task),
        ):
            self.assertEqual(
                cli_tasks.main(
                    args[:3] + ["r2"] + args[4:], cwd=str(self.repo), stdout=out
                ),
                0,
            )
        self.assertEqual(len(exported), 1)
        self.assertIn("untouched=2", out.getvalue())
        out = io.StringIO()
        with mock.patch.object(
            dispatch, "run_configured_pass", side_effect=RuntimeError("secret")
        ):
            self.assertEqual(
                cli_tasks.main(
                    args[:3] + ["r3"] + args[4:], cwd=str(self.repo), stdout=out
                ),
                0,
            )
        self.assertIn("dispatch (report): not run (reason internal)\n", out.getvalue())
        self.assertNotIn("secret", out.getvalue())
        with self.assertRaises(config.ContractError):
            config.parse(GOOD + '\n[dispatch]\non_report = "true"\n')

    def test_report_export_failure_and_skip(self):
        import io

        from shit import cli_tasks

        self.task("a")
        (self.repo / "config.toml").write_text(
            GOOD + "\n[dispatch]\non_report = true\n"
        )
        args = [
            "report",
            "add",
            "a",
            "r1",
            "--outcome",
            "success",
            "--summary",
            "done",
            "--actor",
            "human",
        ]
        out = io.StringIO()
        with mock.patch.object(
            dispatch,
            "exporter_factory_hook",
            lambda p, d: mock.Mock(side_effect=RuntimeError("secret")),
        ):
            self.assertEqual(cli_tasks.main(args, cwd=str(self.repo), stdout=out), 0)
        self.assertIn("failed=1", out.getvalue())
        self.assertNotIn("secret", out.getvalue())
        out = io.StringIO()
        with mock.patch.object(dispatch, "run_configured_pass") as run:
            self.assertEqual(
                cli_tasks.main(
                    args[:3] + ["r2"] + args[4:] + ["--no-dispatch"],
                    cwd=str(self.repo),
                    stdout=out,
                ),
                0,
            )
        run.assert_not_called()
        self.assertNotIn("dispatch (report)", out.getvalue())
