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
            max_seconds=30,
            now=self.tick(),
            config={},
            provider_policy=None,
            busy_timeout_ms=5000,
        )
        self.assertEqual(seen[0][2], "running")
        self.assertEqual(result["counts"]["exported"], 1)
