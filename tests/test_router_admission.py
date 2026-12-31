"""Admission across host events, standalone reservations and the command boundary."""

import io
import json
import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import _bootstrap  # noqa: F401
import pytest

from shit import cli, pool_guard, router, router_guard
from shit.router_activity import apply, locked_file


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SHIT_TASK_CLASS", raising=False)
    (tmp_path / "shit.toml").write_text(
        '[router]\n[pace_guard]\npace_file=".shit/pace.json"\n'
    )
    return router.validate_router({})


def event(tool="Agent", **data):
    return {"tool_name": tool, "session_id": "test", "tool_input": data}


def admit(cfg, body, **kw):
    return router_guard.admit(cfg, body, used_pct=10, pace=0.4, **kw)


def test_shared_launch(cfg):
    with (
        pytest.raises(RuntimeError),
        router_guard.launch(
            cfg, session="s", worker="one", model="complex", used_pct=10, pace=0.4
        ) as first,
    ):
        [second] = admit(cfg, event(model="complex"))
        assert first["id"] != second["id"]
        with pytest.raises(ValueError):
            admit(cfg, event(model="complex"))
        raise RuntimeError
    admit(cfg, event(model="complex"))


def test_binding(cfg):
    slots = admit(
        cfg, event("swarm", action="add", name="build", count=2, model="complex")
    )
    stop = {
        "session_id": "test",
        "hook_event_name": "Stop",
        "reservation": slots[0]["id"],
    }
    for wrong in (
        {"worker": "build-2"},
        {"worker": "build-1", "session_id": "other"},
        {},
    ):
        with pytest.raises(ValueError):
            admit(cfg, stop | wrong)
    assert admit(cfg, stop | {"worker": "build-1"}) == slots[:1]
    with pytest.raises(ValueError):
        admit(cfg, stop | {"worker": "build-1"})
    assert (
        admit(cfg, event("SwarmModel", target="build", model="small"))[0]["id"]
        == slots[1]["id"]
    )


@pytest.mark.parametrize(
    "script",
    [
        "while True: agent(model='complex')",
        "for x in xs: agent(model='complex')",
        "async for x in xs: agent(model='complex')",
        "[agent(model='complex') for x in xs]",
        "(agent(model='complex') for x in xs)",
        "{agent(model='complex') for x in xs}",
        "{x: agent(model='complex') for x in xs}",
        "def go(): agent(model='complex')",
        "async def go(): agent(model='complex')",
        "lambda: agent(model='complex')",
        "class X: agent(model='complex')",
        "parallel(*jobs)",
        "agent(**options)",
        "getattr(x, 'agent')()",
        "map(agent, jobs)",
        "agent(model='complex', count=10)",
        "agent(model=name)",
        "call_tool('agent')",
    ],
)
def test_dynamic(cfg, script):
    with pytest.raises((ValueError, pool_guard.EventError)):
        admit(cfg, event("run_workflow", Script=script))


def test_workflow(cfg):
    body = event(
        "run_workflow",
        Script="parallel(agent(model='complex'),invoke_subagent(model='complex'))",
    )
    slots = admit(cfg, body)
    assert len(slots) == 2 and all(s["worker"] is None for s in slots)
    with pytest.raises(ValueError):
        admit(cfg, event(model="complex"))


def test_attestations(cfg, monkeypatch):
    for data in (
        {"agent_type": "unknown"},
        {"brief": "class: fake"},
        {"agent_type": "security-review"},
        {"agent_type": "worker", "prompt": "class: security-review"},
        {"target_paths": ["auth.py"]},
    ):
        with pytest.raises(ValueError):
            admit(cfg, event(model="small", **data))
    monkeypatch.setenv("SHIT_TASK_CLASS", "bad")
    with pytest.raises(ValueError):
        admit(cfg, event(model="small"))
    monkeypatch.setenv("SHIT_TASK_CLASS", "security")
    with pytest.raises(ValueError):
        admit(cfg, event(model="cyber", agent_type="worker"))
    admit(cfg, event(model="cyber", worker="audit"))
    with pytest.raises(ValueError):
        admit(cfg, event("SwarmModel", target="audit", model="small"))


def test_approval(cfg):
    for body in (
        event("switch_model", approved_by_user=True),
        event("SwarmModel", target="lead", model="small"),
    ):
        with pytest.raises(ValueError):
            admit(cfg, body)
        assert admit(cfg, body, approved_by_user=True) == []


def test_cli(cfg, tmp_path, monkeypatch, capsys):
    def run(*args, payload=None, expected=0):
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
        assert cli.main(list(args)) == expected
        output = capsys.readouterr().out
        return json.loads(output) if output else None

    assert run("router", "--task-class", "mechanical")["model"] == "mechanical"
    reserve = ("router", "--reserve", "--model", "complex", "--session", "test")
    run(*reserve, expected=2)
    (tmp_path / ".shit").mkdir(mode=0o700, exist_ok=True)
    path = tmp_path / ".shit" / "pace.json"

    def publish(used):
        path.write_text(
            json.dumps(
                {"used_percent": used, "elapsed_percent": 50, "updated_at": time.time()}
            )
        )

    publish(25)
    assert run("pace") == {"used_percent": 25, "pace": 0.5}
    [slot] = run(*reserve)
    run("router", "--hook", payload=event(model="complex"), expected=2)
    run("router", "--stop", slot["id"], "--session", "test")
    publish(40)
    run(*reserve, expected=2)
    run("router", "--hook", payload=event(model="small"))
    row = {
        "deterministic_tier": "T1_SMALL",
        "model": "small",
        "effort": "low",
        "escalated": False,
        "rounds_to_clear": 1,
        "quota_pct_delta": 0.1,
    }
    run("router", "--record-outcome", payload=row)
    assert run("pace", "--report")["count"] == 1
    run("router", "--record-outcome", payload=[], expected=3)


class ActivityTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "state" / "activity.jsonl"
        self.cfg = {"activity_path": self.path, "scarce_pool": "rare"}

    def reserve(self, worker=None, **kwargs):
        opts = {"session": "s", "pool": "rare", "used_pct": 10, "pace": 0.5}
        return apply(self.cfg, "reserve", worker=worker, **(opts | kwargs))

    def rows(self):
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def test_concurrent_global_limit(self):
        def launch(i):
            try:
                return self.reserve(session=str(i))
            except ValueError:
                return []

        with ThreadPoolExecutor(8) as executor:
            rows = [r for result in executor.map(launch, range(12)) for r in result]
        self.assertCountEqual(rows, self.rows())
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({UUID(row["id"]) for row in rows}), 2)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(Path(str(self.path) + ".lock").stat().st_mode & 0o777, 0o600)

    def test_caps_and_missing(self):
        for pct, pace in [
            (40, 0),
            (0, 1),
            (None, 0),
            (5, None),
            (0, float("nan")),
            (False, 0),
        ]:
            with self.subTest(pct=pct, pace=pace), self.assertRaises(ValueError):
                self.reserve(used_pct=pct, pace=pace)
        self.reserve(used_pct=25)
        with self.assertRaises(ValueError):
            self.reserve(used_pct=25)
        self.assertEqual(len(self.rows()), 1)

    def test_switch_exact_groups_and_all(self):
        pair = self.reserve("build", pool="basic", count=2)
        self.assertEqual([r["worker"] for r in pair], ["build-1", "build-2"])
        self.assertEqual([r["group"] for r in pair], ["build", "build"])
        self.reserve("build-3", pool="basic")
        self.reserve(pool="basic")
        self.reserve("else", pool="basic", session="different")
        args = {"session": "s", "worker": "build", "pool": "rare", "pace": 0.5}
        with self.assertRaises(ValueError):
            apply(self.cfg, "switch", used_pct=25, **args)
        self.assertEqual(self.rows()[:2], pair)
        switched = apply(self.cfg, "switch", used_pct=24, **args)
        self.assertEqual(switched, [r | {"pool": "rare"} for r in pair])
        self.assertEqual([r["pool"] for r in self.rows()[2:]], ["basic"] * 3)
        apply(self.cfg, "switch", worker="all", pool="other", session="s")
        self.assertEqual(
            [r["pool"] for r in self.rows()], ["other"] * 3 + ["basic"] * 2
        )

    def test_ambiguous_or_missing_target(self):
        self.reserve("pair", count=2, pool="basic")
        with self.assertRaises(ValueError):
            self.reserve("pair-1", pool="basic")
        self.reserve("pair", pool="basic")
        for worker in ("pair", "absent", None):
            with self.assertRaises(ValueError):
                apply(self.cfg, "switch", session="s", worker=worker, pool="other")
        self.assertEqual([r["pool"] for r in self.rows()], ["basic"] * 3)

    def test_cyber_boundary(self):
        self.reserve("a", pool="basic")
        self.reserve("b", pool="special")
        for pool in ["basic", "special"]:
            with self.assertRaises(ValueError):
                apply(
                    self.cfg,
                    "switch",
                    session="s",
                    worker="all",
                    pool=pool,
                    cyber_pool="special",
                )
        self.assertEqual([r["pool"] for r in self.rows()], ["basic", "special"])

    def test_stop_exact_binding_and_stale_stop(self):
        row = self.reserve("w")[0]
        anonymous = self.reserve()[0]
        stop = {"session": "s", "worker": "w", "reservation": row["id"]}
        for override in (
            {"session": "t"},
            {"worker": None},
            {"reservation": None},
            {"reservation": anonymous["id"]},
        ):
            with self.assertRaises(ValueError):
                apply(self.cfg, "stop", **(stop | override))
        self.assertEqual(apply(self.cfg, "stop", **stop), [row])
        replacement = self.reserve("w")[0]
        with self.assertRaises(ValueError):
            apply(self.cfg, "stop", **stop)
        self.assertEqual(self.rows(), [anonymous, replacement])

    def test_failed_publish_and_corrupt_state(self):
        expected = self.reserve()
        with patch("os.rename", side_effect=OSError), self.assertRaises(ValueError):
            self.reserve()
        self.assertEqual(self.rows(), expected)
        self.path.write_text("{}\n")
        with self.assertRaises(ValueError):
            self.reserve()
        self.assertEqual(self.path.read_text(), "{}\n")

    def test_unsafe_paths(self):
        self.reserve()
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.reserve()
        self.path.chmod(0o600)
        os.link(self.path, self.path.with_suffix(".copy"))
        with self.assertRaises(ValueError):
            self.reserve()
        self.path.unlink()
        self.path.symlink_to(self.path.with_suffix(".copy"))
        with self.assertRaises(ValueError):
            self.reserve()
        self.path.unlink()
        lock = Path(str(self.path) + ".lock")
        lock.unlink()
        lock.symlink_to(self.path.with_suffix(".copy"))
        with self.assertRaises(ValueError):
            self.reserve()

    def test_shared_append_and_busy(self):
        with locked_file(self.path, append=True) as stream:
            stream.write(b"record")
            with self.assertRaises(ValueError), locked_file(self.path, timeout=0):
                self.fail("conflicting lock allowed")
        with locked_file(self.path) as stream:
            self.assertEqual(stream.read(), b"record")

    def test_anonymous_batch_and_custom_limits(self):
        self.cfg.update(
            max_concurrent_scarce=3, weekly_cap_pct=60, pace_cap=2, reduce_at_pct=50
        )
        rows = self.reserve(count=3, used_pct=45, pace=1.5)
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertIsNone(row["worker"])
            self.assertIsNone(row["group"])
        with self.assertRaises(ValueError):
            self.reserve()
        apply(self.cfg, "stop", session="s", reservation=rows[1]["id"])
        self.assertEqual(self.rows(), [rows[0], rows[2]])

    def test_invalid_batch_and_parent_link(self):
        for count in (0, True, 1.5, 1025):
            with self.assertRaises(ValueError):
                self.reserve(count=count)
        self.path.parent.symlink_to(self.path.parent.parent)
        with self.assertRaises(ValueError):
            self.reserve()
        self.assertFalse(self.path.exists())

    def test_duplicate_record_and_truncation(self):
        self.reserve()
        data = self.path.read_bytes()
        for invalid in [data + data, data[:-1], data.replace(b"{", b'{"worker":null,')]:
            self.path.write_bytes(invalid)
            with self.assertRaises(ValueError):
                self.reserve()
            self.assertEqual(self.path.read_bytes(), invalid)


def test_hook_effort(cfg):
    for data in (
        {"model": "small", "effort": "high", "override": True},
        {"model": "standard", "effort": "low", "target_paths": ["auth.py"]},
        {"model": "cyber", "agent_type": "security", "effort": "low"},
        {
            "model": "small",
            "effort": "high",
            "round_number": 2,
            "escalation_proof": {"failed_tests": ["a", "b"]},
        },
    ):
        with pytest.raises(ValueError):
            admit(cfg, event(**data))
    assert admit(
        cfg,
        event(
            model="small",
            effort="high",
            round_number=2,
            escalation_proof={"failed_tests": ["a", "a"]},
        ),
    )


def test_hook_and_launcher_compete(cfg):
    def attempt(index):
        try:
            if index % 2:
                return admit(cfg, event(model="complex"))
            return apply(
                cfg, "reserve", session="other", pool="scarce", pace=0.25, used_pct=10
            )
        except ValueError:
            return []

    with ThreadPoolExecutor(6) as workers:
        assert sum(map(len, workers.map(attempt, range(12)))) == 2
