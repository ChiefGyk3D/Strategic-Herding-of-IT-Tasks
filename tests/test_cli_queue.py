import io
import json
import unittest
from unittest import mock

import _bootstrap  # noqa: F401
from test_store_queue import Base, code_of

from shit import audit_export, cli_queue, errors, queue_records, store


class QueueCliTests(unittest.TestCase):
    def run_command(self, args, snapshot=None, edges=None):
        out, err = io.StringIO(), io.StringIO()
        data = snapshot if snapshot is not None else {}
        with (
            mock.patch.object(cli_queue.cli_tasks, "_open"),
            mock.patch.object(cli_queue, "_read", return_value=(data, edges or [], {})),
        ):
            code = cli_queue.main(args, stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_mixed_states_and_limit(self):
        data = {
            f"t{i}": {"state": state, "attempts": 0}
            for i, state in enumerate(queue_records.STATES)
        }
        code, out, _ = self.run_command(["status", "--json"], data)
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out)["counts"], dict.fromkeys(queue_records.STATES, 1)
        )
        code, out, _ = self.run_command(["list", "--limit", "2", "--json"], data)
        self.assertEqual(len(json.loads(out)["tasks"]), 2)
        self.assertEqual(code, 0)

    def test_graph_escapes_terminal_controls(self):
        _, out, _ = self.run_command(
            ["graph"], edges=[{"task_id": "a\x1b", "needs_id": "b", "type": "hard"}]
        )
        self.assertNotIn("\x1b", out)

    def test_limit_refuses_out_of_range(self):
        self.assertNotEqual(self.run_command(["list", "--limit", "0"])[0], 0)


class QueueStoreTests(Base):
    def test_hold_retry_and_refusals(self):
        self.task("t1")
        self.assertEqual(
            code_of(store.queue_hold_task, self.conn, "t1", "reason", self.tick()),
            errors.ILLEGAL_TRANSITION,
        )
        self.claim("t1")
        for reason in ("", "x\n", "x\x1b", "x" * 501):
            self.assertIsNotNone(
                code_of(store.queue_hold_task, self.conn, "t1", reason, self.tick())
            )
        store.queue_hold_task(self.conn, "t1", "waiting for owner", self.tick())
        self.assertEqual(self.state("t1")["state"], "hold-owner")
        self.assertEqual(self.lifecycle("t1"), "blocked")
        self.assertEqual(
            self.conn.execute(
                "SELECT blocked_reason FROM tasks WHERE id='t1'"
            ).fetchone()[0],
            "waiting for owner",
        )
        store.queue_reopen(
            self.conn, "t1", "human", "retry", self.tick(), retry_only=True
        )
        self.assertEqual(self.state("t1")["state"], "ready")
        self.assertEqual(
            code_of(
                store.queue_reopen,
                self.conn,
                "t1",
                "human",
                "retry",
                self.tick(),
                retry_only=True,
            ),
            errors.ILLEGAL_TRANSITION,
        )
        self.consistent()

    def test_read_does_not_change_database(self):
        self.task("t1")
        before = self.db.read_bytes()
        snapshot, _, _ = cli_queue._read(self.proj)
        self.assertIn("t1", snapshot)
        self.assertEqual(before, self.db.read_bytes())

    def test_missing_store_is_not_created(self):
        from unittest.mock import Mock

        project = Mock()
        project.exists.return_value = False
        with self.assertRaises(errors.ShitError) as error:
            cli_queue._read(project)
        self.assertEqual(error.exception.code, errors.PRECONDITION)
        project.assert_not_called()

    def test_failed_retry(self):
        self.task("t1")
        lease = self.running("t1")
        store.queue_fail(self.conn, self.present(lease), self.tick())
        store.queue_reopen(
            self.conn, "t1", "human", "retry", self.tick(), retry_only=True
        )
        self.assertEqual(self.state("t1")["state"], "ready")
        self.consistent()


class RealQueueCliTests(Base):
    def command(self, *args):
        out, err = io.StringIO(), io.StringIO()
        code = cli_queue.main(list(args), cwd=str(self.repo), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_cli_hold_retry_and_refusals(self):
        self.task("held")
        self.claim("held")
        audit_export.sync(self.proj, self.conn, accept=True)
        with mock.patch.object(
            cli_queue.store_queue, "_now", side_effect=lambda: self.tick()
        ):
            self.assertEqual(self.command("hold", "held", "--reason", "waiting")[0], 0)
            self.assertEqual(self.state("held")["state"], "hold-owner")
            self.assertEqual(self.command("retry", "held")[0], 0)
            self.assertEqual(self.state("held")["state"], "ready")
            self.assertEqual(
                self.command("retry", "held")[0], errors.ILLEGAL_TRANSITION
            )
            self.assertEqual(
                self.command("hold", "held", "--reason", "waiting")[0],
                errors.ILLEGAL_TRANSITION,
            )

    def test_text_list_and_status(self):
        self.task("alpha")
        code, out, _ = self.command("list")
        self.assertEqual(code, 0)
        self.assertEqual(out, "alpha  ready\n")
        code, out, _ = self.command("status")
        self.assertEqual(code, 0)
        self.assertIn("ready: 1\n", out)

    def test_mixed_real_store_and_read_only_commands(self):
        for name in (
            "waiting",
            "ready",
            "dispatched",
            "running",
            "review",
            "owner",
            "ci",
            "failed",
            "done",
        ):
            self.task(name)
        store.queue_add_edges(
            self.conn, [("waiting", "ready", "draft")], "human", self.tick()
        )
        self.claim("dispatched")
        self.running("running")
        for name in ("review", "done"):
            lease = self.running(name)
            store.queue_submit(self.conn, self.present(lease), self.tick())
        store.transition_task(self.conn, "done", "approved", "human", "ok", self.tick())
        store.queue_complete(
            self.conn, "done", "human", "done", self.tick(), check=lambda row: None
        )
        lease = self.claim("owner")
        store.queue_hold(
            self.conn, self.present(lease), "owner", "reason", "item", self.tick()
        )
        lease = self.claim("ci")
        store.queue_hold(
            self.conn, self.present(lease), "ci", "reason", "item", self.tick()
        )
        lease = self.running("failed")
        store.queue_fail(self.conn, self.present(lease), self.tick())
        before = self.db.read_bytes()
        code, out, _ = self.command("status", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out)["counts"], dict.fromkeys(queue_records.STATES, 1)
        )
        self.assertEqual(json.loads(out)["failure_counts"]["by_task"], {"failed": 1})
        code, out, _ = self.command("graph", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out)["edges"],
            [{"task_id": "waiting", "needs_id": "ready", "type": "draft"}],
        )
        code, out, _ = self.command("list", "--state", "failed", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out)["tasks"], [{"task_id": "failed", "state": "failed"}]
        )
        code, out, _ = self.command("list", "--limit", "2", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["tasks"]), 2)
        self.assertEqual(before, self.db.read_bytes())

    def test_missing_store_does_not_create_directory(self):
        import tempfile
        from pathlib import Path

        from _bootstrap import make_git_dir

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            for action in ("status", "graph", "list"):
                out, err = io.StringIO(), io.StringIO()
                self.assertNotEqual(
                    cli_queue.main([action], cwd=str(root), stdout=out, stderr=err), 0
                )
                self.assertFalse((root / ".shit").exists())


class EnqueueCliTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path

        from _bootstrap import make_git_dir

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        make_git_dir(self.repo / ".git")
        self.assertEqual(self.command("init")[0], 0)

    def command(self, *args):
        import contextlib

        from shit import cli

        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch("os.getcwd", return_value=str(self.repo)),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def create(self, task, title="Title"):
        self.assertEqual(
            self.command(
                "task",
                "create",
                task,
                "--title",
                title,
                "--summary",
                "Summary",
                "--owner",
                "human",
                "--actor",
                "human",
            )[0],
            0,
        )

    def test_end_to_end(self):
        from shit import dispatch

        self.create("task-1", "hostile $(touch example) ; secret-title")
        code, out, err = self.command("queue", "enqueue", "task-1", "--actor", "human")
        self.assertEqual((code, out, err), (0, "task-1 ready\n", ""))
        self.assertNotIn("secret-title", out + err)
        self.assertIn("ready: 1", self.command("queue", "status")[1])
        db = self.repo / ".shit" / store.DB_NAME
        before = db.read_bytes()
        code, out, _ = self.command("dispatch", "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("task-1 would-export none", out)
        self.assertEqual(before, db.read_bytes())
        seen = []
        with mock.patch.object(
            dispatch,
            "exporter_factory_hook",
            lambda p, d: lambda task, lease: seen.append(task),
        ):
            self.assertEqual(self.command("dispatch")[0], 0)
        self.assertEqual(seen, ["task-1"])
        self.assertIn("running: 1", self.command("queue", "status")[1])

    def test_refusals_and_waiting(self):
        from shit import project, store_queue

        self.create("a")
        self.create("b")
        proj = project.Project.open(self.repo)
        try:
            store_queue.add_edges(proj, [("a", "b", "draft")], "human")
        finally:
            proj.close()
        self.assertEqual(
            self.command("queue", "enqueue", "a", "--actor", "human")[:2],
            (0, "a waiting\n"),
        )
        self.assertEqual(
            self.command("queue", "enqueue", "a", "--actor", "human")[0],
            errors.REJECTED,
        )
        self.assertEqual(
            self.command("queue", "enqueue", "missing", "--actor", "human")[0],
            errors.PRECONDITION,
        )
        self.assertEqual(
            self.command(
                "task",
                "move",
                "b",
                "running",
                "--actor",
                "wrapper",
                "--reason",
                "start",
            )[0],
            0,
        )
        self.assertEqual(
            self.command("queue", "enqueue", "b", "--actor", "human")[0],
            errors.ILLEGAL_TRANSITION,
        )

    def test_closed_task_refused(self):
        from shit import cli_tasks, project

        self.create("closed")
        proj = project.Project.open(self.repo)
        try:
            conn = store.connect(proj)
            try:
                for state, actor in (
                    ("running", "wrapper"),
                    ("review", "wrapper"),
                    ("approved", "human"),
                    ("closed", "human"),
                ):
                    store.transition_task(
                        conn,
                        "closed",
                        state,
                        actor,
                        "reason",
                        cli_tasks.commands._now(),
                    )
                audit_export.sync(proj, conn, accept=True)
            finally:
                conn.close()
        finally:
            proj.close()
        self.assertEqual(
            self.command("queue", "enqueue", "closed", "--actor", "human")[0],
            errors.ILLEGAL_TRANSITION,
        )

    def test_enqueue_does_not_read_snapshot(self):
        self.create("atomic")
        with mock.patch.object(
            cli_queue, "_read", side_effect=AssertionError("snapshot read")
        ):
            self.assertEqual(
                self.command("queue", "enqueue", "atomic", "--actor", "human")[:2],
                (0, "atomic ready\n"),
            )
