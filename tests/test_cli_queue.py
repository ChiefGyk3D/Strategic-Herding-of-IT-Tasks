import io
import json
import unittest
from unittest import mock

import _bootstrap  # noqa: F401
from test_store_queue import Base, code_of

from shit import cli_queue, errors, queue_records, store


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
