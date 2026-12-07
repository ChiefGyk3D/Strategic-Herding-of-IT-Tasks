"""Dispatch pass integration tests using the queue adapter's real store."""

from test_store_queue_adapter import AdapterCase

from shit import dispatch, store_queue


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
