"""Admission across host events, standalone reservations and the command boundary."""

import hashlib
import io
import json
import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import _bootstrap  # noqa: F401
from test_config import GOOD

from shit import cli, config, pool_guard, router, router_guard
from shit.router_activity import apply, locked_file


def persisted(row):
    return row | {"id": hashlib.sha256(row["id"].encode("ascii")).hexdigest()}


def event(tool="Agent", **data):
    return {"tool_name": tool, "session_id": "test", "tool_input": data}


def admit(cfg, body, **kw):
    kw.setdefault("on_reserve", [].append)
    return router_guard.admit(cfg, body, used_pct=10, pace=0.4, **kw)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(chdir(root))
        self.enterContext(patch.dict(os.environ))
        os.environ.pop("SHIT_TASK_CLASS", None)
        Path("shit.toml").write_text(
            '[router]\n[pace_guard]\npace_file=".shit/pace.json"\n'
        )
        self.cfg = router.validate_router({})
        self.path = Path(self.cfg["activity_path"])

    def rows(self):
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def test_project_pin_without_router_table(self):
        settings = config.parse(
            GOOD
            + """
[routing]
models = ["pinned"]
cyber_model = "pinned"
[routing.tasks.adversarial-security-review]
models = ["pinned"]
"""
        )
        tier = settings["router"]["tiers"]["CYBER_SECURITY"]
        self.assertEqual(tier["model"], "pinned")

    def test_shared_launch(self):
        cfg = self.cfg
        with (
            self.assertRaises(RuntimeError),
            router_guard.launch(
                cfg, session="s", worker="one", model="complex", used_pct=10, pace=0.4
            ) as first,
        ):
            handles = []
            slots = admit(cfg, event(model="complex"), on_reserve=handles.append)
            self.assertEqual(slots, [{"pool": "scarce"}])
            self.assertEqual(first, slots[0])
            self.assertEqual(len({row["id"] for row in self.rows()}), 2)
            with self.assertRaises(ValueError):
                admit(cfg, event(model="complex"))
            raise RuntimeError
        admit(cfg, event(model="complex"))

    def test_binding(self):
        handles = []
        slots = admit(
            self.cfg,
            event("swarm", action="add", name="build", count=2, model="complex"),
            on_reserve=handles.append,
        )
        self.assertEqual(slots, [{"pool": "scarce"}] * 2)
        self.assertEqual(len(handles), 2)
        self.assertEqual(len({UUID(handle) for handle in handles}), 2)
        rows = self.rows()
        self.assertEqual(
            [r["id"] for r in rows], [persisted({"id": h})["id"] for h in handles]
        )
        stop = {"hook_event_name": "Stop"}
        binding = {"session_id": "test", "worker": "build-1", "reservation": handles[0]}
        for kind in ("Stop", "SubagentStop"):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                admit(self.cfg, {"hook_event_name": kind, **binding})
        with self.assertRaises(ValueError):
            admit(self.cfg, stop | {"tool_input": binding})
        for wrong in (
            binding | {"worker": "build-2"},
            binding | {"session_id": "other"},
            binding | {"reservation": rows[0]["id"]},
            {"session_id": "test", "reservation": handles[0]},
        ):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                admit(self.cfg, stop | binding, host_stop_event=wrong)
        self.assertEqual(self.rows(), rows)
        self.assertEqual(admit(self.cfg, stop, host_stop_event=binding), slots[:1])
        with self.assertRaises(ValueError):
            admit(self.cfg, stop, host_stop_event=binding)
        self.assertEqual(
            admit(self.cfg, event("SwarmModel", target="build", model="small")),
            [{"pool": "general"}],
        )
        self.assertEqual(self.rows(), [rows[1] | {"pool": "general"}])

    def test_missing_binding_callback(self):
        with self.assertRaises(ValueError):
            admit(self.cfg, event(model="complex"), on_reserve=None)
        self.assertFalse(self.path.exists())

    def test_failed_binding_delivery_rolls_back_batch(self):
        handles = []

        def deliver(handle):
            if handles:
                raise ValueError("delivery failed")
            handles.append(handle)

        admit(self.cfg, event(model="small"))
        before = self.rows()
        with self.assertRaisesRegex(ValueError, "delivery failed"):
            admit(self.cfg, event(model="complex", count=2), on_reserve=deliver)
        self.assertEqual(len(handles), 1)
        self.assertEqual(self.rows(), before)

    def test_dynamic(self):
        for script in (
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
        ):
            with (
                self.subTest(script=script),
                self.assertRaises((ValueError, pool_guard.EventError)),
            ):
                admit(self.cfg, event("run_workflow", Script=script))

    def test_workflow(self):
        cfg = self.cfg
        body = event(
            "run_workflow",
            Script="parallel(agent(model='complex'),invoke_subagent(model='complex'))",
        )
        slots = admit(cfg, body)
        self.assertEqual(slots, [{"pool": "scarce"}] * 2)
        self.assertEqual([r["worker"] for r in self.rows()], [None, None])
        with self.assertRaises(ValueError):
            admit(cfg, event(model="complex"))

    def test_attestations(self):
        cfg = self.cfg
        for data in (
            {"agent_type": "unknown"},
            {"brief": "class: fake"},
            {"agent_type": "security-review"},
            {"agent_type": "worker", "prompt": "class: security-review"},
        ):
            with self.assertRaises(ValueError):
                admit(cfg, event(model="small", **data))
        os.environ["SHIT_TASK_CLASS"] = "bad"
        with self.assertRaises(ValueError):
            admit(cfg, event(model="small"))
        os.environ["SHIT_TASK_CLASS"] = "security"
        with self.assertRaises(ValueError):
            admit(cfg, event(model="cyber", agent_type="worker"))
        admit(cfg, event(model="cyber", worker="audit"))
        with self.assertRaises(ValueError):
            admit(cfg, event("SwarmModel", target="audit", model="small"))

    def test_implementer_declaration_cannot_mask_security_intent(self):
        for key in ("task_class", "class"):
            for field, value in (
                ("prompt", "Perform a security review of this change."),
                ("prompt", "Prepare a threat-model for this change."),
                ("prompt", "Run the Daybreak review."),
                ("description", "Security review"),
                ("role", "security-review"),
                ("subagent_type", "security-review"),
            ):
                with self.subTest(key=key, field=field):
                    body = event(model="small", **{key: "implementer", field: value})
                    with self.assertRaises(ValueError):
                        admit(self.cfg, body)
        self.assertFalse(self.path.exists())

    def test_prompt_alone_can_require_cyber(self):
        body = event(
            model="cyber",
            task_class="implementer",
            prompt="Perform a security review of this change.",
        )
        self.assertEqual(admit(self.cfg, body), [{"pool": "cyber"}])

    def test_nonsecurity_host_and_tool_classes_must_agree(self):
        body = event(model="small", task_class="implementer")
        with self.assertRaises(ValueError):
            admit(self.cfg, body, trusted_evidence={"task_class": "researcher"})
        with (
            patch.dict(os.environ, SHIT_TASK_CLASS="researcher"),
            self.assertRaises(ValueError),
        ):
            admit(self.cfg, body)
        self.assertEqual(
            admit(self.cfg, body, trusted_evidence={"task_class": "implementer"}),
            [{"pool": "general"}],
        )

    def test_host_security_rejects_conflicting_class_even_on_cyber(self):
        for source in ("environment", "trusted_evidence"):
            with self.subTest(source=source), patch.dict(os.environ):
                evidence = {}
                if source == "environment":
                    os.environ["SHIT_TASK_CLASS"] = "security"
                else:
                    evidence["task_class"] = "security"
                for key in ("task_class", "class"):
                    with self.subTest(key=key), self.assertRaises(ValueError):
                        admit(
                            self.cfg,
                            event(model="cyber", **{key: "implementer"}),
                            trusted_evidence=evidence,
                        )
                self.assertEqual(
                    admit(self.cfg, event(model="cyber"), trusted_evidence=evidence),
                    [{"pool": "cyber"}],
                )

    def test_ordinary_implementer_admitted(self):
        body = event(
            model="small",
            task_class="implementer",
            prompt="Open tests/test_router.py and fix a typo.",
        )
        self.assertEqual(admit(self.cfg, body), [{"pool": "general"}])

    def test_verified_design_requires_complex_model(self):
        evidence = {"task_class": "design"}
        with self.assertRaises(ValueError):
            admit(self.cfg, event(model="small"), trusted_evidence=evidence)
        self.assertEqual(
            admit(self.cfg, event(model="complex"), trusted_evidence=evidence),
            [{"pool": "scarce"}],
        )

    def test_conflicting_host_classes_denied(self):
        with (
            patch.dict(os.environ, SHIT_TASK_CLASS="implementer"),
            self.assertRaises(ValueError),
        ):
            admit(
                self.cfg,
                event(model="small"),
                trusted_evidence={"task_class": "researcher"},
            )

    def test_routing_evidence_sources(self):
        signals = {
            "labels": ["security", "architecture"],
            "file_count": 999,
            "diff_lines": 99999,
            "target_paths": ["auth/security.py"],
        }
        cases = [
            ({key: value}, "T2_STANDARD" if key == "target_paths" else "T3_COMPLEX")
            for key, value in signals.items()
        ]
        cases.append((signals, "T3_COMPLEX"))

        # Admission returns only the pool. Observe the real recommendation too.
        route = router.route
        tiers = []

        def observe(*args, **kwargs):
            result = route(*args, **kwargs)
            tiers.append(result["deterministic_tier"])
            return result

        with patch.object(router, "route", observe):
            baseline = admit(self.cfg, event(model="small"))
            self.assertEqual(baseline, [{"pool": "general"}])
            self.assertEqual(tiers, ["T1_SMALL"])
            script = "agent(model='small')"
            with self.assertRaisesRegex(ValueError, "ambiguous workflow"):
                admit(self.cfg, event("run_workflow", Script=script, unknown=True))
            for evidence, expected in cases:
                for body in (
                    event(model="small", **evidence),
                    event("swarm", action="add", model="small", **evidence),
                    event("run_workflow", Script=script, **evidence),
                ):
                    with self.subTest(body=body):
                        tiers.clear()
                        self.assertEqual(admit(self.cfg, body), baseline)
                        self.assertEqual(tiers, ["T1_SMALL"])
                with (
                    self.subTest(tool_input=evidence),
                    self.assertRaisesRegex(ValueError, "high effort"),
                ):
                    admit(self.cfg, event(model="small", effort="high", **evidence))
                with self.subTest(trusted_evidence=evidence):
                    tiers.clear()
                    if "target_paths" in evidence:
                        with self.assertRaisesRegex(ValueError, "below path floor"):
                            admit(
                                self.cfg,
                                event(model="small"),
                                trusted_evidence=evidence,
                            )
                    else:
                        self.assertEqual(
                            admit(
                                self.cfg,
                                event(model="small", effort="high"),
                                trusted_evidence=evidence,
                            ),
                            baseline,
                        )
                    self.assertEqual(tiers, [expected])

    def test_approval(self):
        cfg = self.cfg
        for body in (
            event("switch_model", approved_by_user=True),
            event("SwarmModel", target="lead", model="small"),
        ):
            with self.assertRaises(ValueError):
                admit(cfg, body)
            self.assertEqual(admit(cfg, body, approved_by_user=True), [])

    def test_cli(self):
        stream = self.enterContext(tempfile.TemporaryFile())
        channel = ("--binding-fd", str(stream.fileno()))

        def run(*args, payload=None, expected=0):
            with (
                patch("sys.stdin", io.StringIO(json.dumps(payload))),
                redirect_stdout(io.StringIO()) as out,
            ):
                self.assertEqual(cli.main(list(args)), expected)
            output = out.getvalue()
            return json.loads(output) if output else None

        self.assertEqual(
            run("router", "--task-class", "mechanical")["model"], "mechanical"
        )
        reserve = ("router", "--reserve", "--model", "complex", "--session", "test")
        run(*reserve, *channel, expected=2)
        Path(".shit").mkdir(mode=0o700, exist_ok=True)
        path = Path(".shit") / "pace.json"

        def publish(used):
            path.write_text(
                json.dumps(
                    {
                        "used_percent": used,
                        "elapsed_percent": 50,
                        "updated_at": time.time(),
                    }
                )
            )

        publish(25)
        self.assertEqual(run("pace"), {"used_percent": 25, "pace": 0.5})
        run(*reserve, expected=2)
        if self.path.exists():
            self.assertEqual(self.rows(), [])
        self.assertEqual(run(*reserve, *channel), [{"pool": "scarce"}])
        run("router", "--hook", *channel, payload=event(model="complex"), expected=2)
        stream.seek(0)
        raw = stream.read().decode("ascii")
        handle = str(UUID(raw.strip()))
        self.assertEqual(raw, handle + "\n")
        before = self.rows()
        run("router", "--stop", handle, "--session", "test", expected=2)
        binding = {"session_id": "test", "worker": None, "reservation": handle}
        run(
            "router",
            "--hook",
            payload={"hook_event_name": "Stop", **binding},
            expected=2,
        )
        self.assertEqual(self.rows(), before)
        self.assertEqual(
            run("router", "--host-stop", payload=binding), [{"pool": "scarce"}]
        )
        self.assertEqual(self.rows(), [])
        publish(40)
        run(*reserve, *channel, expected=2)
        run("router", "--hook", payload=event(model="small"), expected=2)
        self.assertEqual(self.rows(), [])
        self.assertEqual(
            run("router", "--hook", *channel, payload=event(model="small", count=2)),
            [{"pool": "general"}] * 2,
        )
        stream.seek(len(raw))
        self.assertEqual(
            len({UUID(line.decode("ascii").strip()) for line in stream}), 2
        )
        row = {
            "deterministic_tier": "T1_SMALL",
            "model": "small",
            "effort": "low",
            "escalated": False,
            "rounds_to_clear": 1,
            "quota_pct_delta": 0.1,
        }
        run("router", "--record-outcome", payload=row)
        self.assertEqual(run("pace", "--report")["count"], 1)
        run("router", "--record-outcome", payload=[], expected=3)

    def test_hook_effort(self):
        cfg = self.cfg
        for data in (
            {"model": "small", "effort": "high", "override": True},
            {"model": "cyber", "agent_type": "security", "effort": "low"},
            {
                "model": "small",
                "effort": "high",
                "round_number": 2,
                "escalation_proof": {"failed_tests": ["a", "b"]},
            },
        ):
            with self.assertRaises(ValueError):
                admit(cfg, event(**data))
        with self.assertRaisesRegex(ValueError, "below path floor"):
            admit(
                cfg,
                event(model="standard", effort="low"),
                trusted_evidence={"target_paths": ["auth.py"]},
            )
        evidence = {"round_number": 2, "escalation_proof": {"failed_tests": ["a", "a"]}}
        body = event(model="small", effort="high", **evidence)
        with self.assertRaises(ValueError):
            admit(cfg, body)
        for key, value in evidence.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                admit(cfg, body, trusted_evidence={key: value})
        self.assertEqual(
            admit(cfg, event(model="small", effort="high"), trusted_evidence=evidence),
            [{"pool": "general"}],
        )

    def test_cyber_effort(self):
        for effort in ("low", "medium"):
            with self.subTest(config=effort), self.assertRaises(ValueError):
                router.validate_router(
                    {"tiers": {"CYBER_SECURITY": {"effort": effort}}}
                )
            with self.subTest(admission_config=effort), self.assertRaises(ValueError):
                admit(
                    {"tiers": {"CYBER_SECURITY": {"effort": effort}}},
                    event(model="cyber", agent_type="security"),
                )
            with self.subTest(request=effort), self.assertRaises(ValueError):
                admit(
                    self.cfg, event(model="cyber", agent_type="security", effort=effort)
                )
        self.assertEqual(
            admit(self.cfg, event(model="cyber", agent_type="security", effort="high")),
            [{"pool": "cyber"}],
        )

    def test_hook_and_launcher_compete(self):
        cfg = self.cfg

        def attempt(index):
            try:
                if index % 2:
                    return admit(cfg, event(model="complex"))
                return apply(
                    cfg,
                    "reserve",
                    session="other",
                    pool="scarce",
                    pace=0.25,
                    used_pct=10,
                )
            except ValueError:
                return []

        with ThreadPoolExecutor(6) as workers:
            self.assertEqual(sum(map(len, workers.map(attempt, range(12)))), 2)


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
        self.assertCountEqual([persisted(row) for row in rows], self.rows())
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
        pair = [persisted(r) for r in self.reserve("build", pool="basic", count=2)]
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
        self.assertEqual(apply(self.cfg, "stop", **stop), [persisted(row)])
        replacement = self.reserve("w")[0]
        with self.assertRaises(ValueError):
            apply(self.cfg, "stop", **stop)
        self.assertEqual(self.rows(), [persisted(anonymous), persisted(replacement)])

    def test_failed_publish_and_corrupt_state(self):
        expected = [persisted(r) for r in self.reserve()]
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
        self.assertEqual(self.rows(), [persisted(rows[0]), persisted(rows[2])])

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
