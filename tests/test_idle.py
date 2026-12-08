"""The configurable idle policy (issue 104): `shit ready`, `shit idle check`, the [idle] configuration table.

Real repositories and real databases in temporary directories. The policy function is pure and takes the clock as an
argument, so no test sleeps. Every rule has an accepted and a refused case.
"""

import ast
import io
import json
import os
import re
import stat
import unittest
from unittest import mock

from _bootstrap import ROOT
from test_store_queue_adapter import BASE, AdapterCase

from shit import cli_tasks, config, dispatch, idle, store_queue
from shit.errors import ContractError, ShitError

GOOD = (
    (ROOT / "tests" / "test_config.py")
    .read_text()
    .split('GOOD = """\\\n', 1)[1]
    .split('"""', 1)[0]
)
CFG = dict(config.DEFAULTS["idle"])
BIDI = "a" + chr(0x202E) + "b"


def cfg(**changes):
    return {**CFG, **changes}


def policy(ready=1, workers=0, state=None, now=1000, answered=True, **changes):
    ids = [f"t{n}" for n in range(1, ready + 1)]
    return idle.evaluate(cfg(**changes), ids, workers, state or {}, now, answered)


def parse(extra):
    return config.parse(GOOD + extra)


class ConfigTests(unittest.TestCase):
    def test_defaults_are_warn_six_and_safe_limits(self):
        self.assertEqual(
            config.parse(GOOD)["idle"],
            {
                "mode": "warn",
                "capacity": 6,
                "min_gap_seconds": 300,
                "max_blocks_per_hour": 3,
                "source": "queue",
                "message": "dispatch ready work before ending the turn",
                "dispatch": False,
            },
        )

    def test_each_key_is_accepted(self):
        out = parse(
            '\n[idle]\nmode = "block"\ncapacity = 2\nmin_gap_seconds = 0\nmax_blocks_per_hour = 0\n'
            'source = "file"\nready_file = ".shit/ready.json"\nmessage = "start the next task"\n'
        )["idle"]
        self.assertEqual(
            (out["mode"], out["capacity"], out["source"], out["message"]),
            ("block", 2, "file", "start the next task"),
        )

    def test_each_bad_value_is_refused_with_code_3(self):
        for bad in (
            'dispatch = "true"',
            'mode = "stop"',
            "capacity = 0",
            "capacity = 1001",
            "capacity = true",
            "min_gap_seconds = -1",
            "min_gap_seconds = 86401",
            "max_blocks_per_hour = 1001",
            'source = "command"',
            'message = ""',
            'message = "<fill in>"',
            'message = "first\\nsecond"',
            f'message = "{BIDI}"',
            "message = 5",
            "extra = 1",
            'ready_file = "/tmp/x"',
            'ready_file = ".shit/../x"',
            'ready_file = "other/x.json"',
        ):
            with self.subTest(bad=bad), self.assertRaises(ContractError) as ctx:
                parse("\n[idle]\n" + bad + "\n")
            self.assertEqual(ctx.exception.code, 3)

    def test_file_source_needs_a_ready_file(self):
        with self.assertRaises(ContractError):
            parse('\n[idle]\nsource = "file"\n')

    def test_file_source_rejects_dispatch(self):
        with self.assertRaises(ContractError) as error:
            parse(
                '\n[idle]\nsource = "file"\nready_file = ".shit/ready.json"\ndispatch = true\n'
            )
        self.assertEqual(error.exception.code, 3)

    def test_the_template_documents_the_table(self):
        text = (ROOT / "templates" / "config.toml").read_text()
        for key in config.SCHEMA["idle"]:
            self.assertIn(key, text)


class PolicyTests(unittest.TestCase):
    def test_idle_truth_table(self):
        for workers, ready, want in (
            (0, 1, True),
            (5, 1, True),
            (6, 1, False),
            (7, 3, False),
            (0, 0, False),
        ):
            with self.subTest(workers=workers, ready=ready):
                got = policy(ready, workers, mode="block")
                self.assertEqual(got.decision == "block", want)
                self.assertEqual(got.idle, want)

    def test_capacity_is_operator_config(self):
        self.assertEqual(policy(1, 2, mode="block", capacity=2).decision, "ok")
        self.assertEqual(policy(1, 2, mode="block", capacity=3).decision, "block")

    def test_off_and_warn_never_block(self):
        self.assertEqual(policy(mode="off").decision, "ok")
        got = policy(mode="warn")
        self.assertEqual((got.decision, got.state), ("warn", {}))

    def test_a_block_needs_proof_the_owner_message_was_answered(self):
        self.assertEqual(policy(mode="block", answered=False).decision, "warn")
        self.assertEqual(policy(mode="block", answered=True).decision, "block")

    def test_debounce_same_state_min_gap_and_hourly_cap(self):
        c = {"mode": "block", "min_gap_seconds": 300, "max_blocks_per_hour": 2}
        first = policy(1, 0, now=1000, **c)
        self.assertEqual(first.decision, "block")
        same = policy(1, 0, state=first.state, now=2000, **c)
        self.assertEqual(
            same.decision, "warn"
        )  # same state as the preceding idle state
        gap = policy(2, 0, state=first.state, now=1100, **c)
        self.assertEqual(
            gap.decision, "warn"
        )  # the previous block is newer than the minimum gap
        second = policy(2, 0, state=first.state, now=1400, **c)
        self.assertEqual(second.decision, "block")
        capped = policy(3, 0, state=second.state, now=1800, **c)
        self.assertEqual(capped.decision, "warn")  # two blocks in the hour
        later = policy(3, 0, state=second.state, now=5000, **c)
        self.assertEqual(later.decision, "block")  # the hour rolled over

    def test_a_suppressed_block_leaves_the_state_alone(self):
        first = policy(1, mode="block", now=1000)
        again = policy(1, mode="block", state=first.state, now=1010)
        self.assertEqual(again.state, first.state)

    def test_the_text_holds_counts_and_the_operator_wording_only(self):
        got = policy(3, 1, mode="block", message="start the next task")
        self.assertEqual(
            got.text, "idle: 3 ready, 1 of 6 workers running; start the next task"
        )

    def test_a_hash_covers_ids_and_workers(self):
        self.assertNotEqual(idle.state_hash(["a"], 0), idle.state_hash(["a"], 1))
        self.assertEqual(idle.state_hash(["b", "a"], 0), idle.state_hash(["a", "b"], 0))


class QueueSourceTests(AdapterCase):
    def read(self, now=None):
        return idle.read_queue(self.proj, self.clock + 1 if now is None else now)

    def test_ready_tasks_are_listed_in_order_and_a_claim_counts_as_a_worker(self):
        for name in ("b-task", "a-task", "c-task"):
            self.task(name)
        self.assertEqual(self.read(), (["a-task", "b-task", "c-task"], 0))
        self.claim("a-task")
        self.assertEqual(self.read(), (["b-task", "c-task"], 1))

    def test_a_waiting_task_is_not_ready(self):
        self.task("first")
        self.task("second")
        store_queue.add_edge(
            self.proj, "second", "first", "draft", "human", now=self.tick()
        )
        self.assertEqual(self.read()[0], ["first"])

    def test_an_expired_lease_is_not_a_worker(self):
        self.task("only")
        self.claim("only")
        self.assertEqual(self.read(1_900_000_000)[1], 0)

    def test_no_store_file_means_nothing_ready(self):
        self.assertEqual(idle.read_queue(self.proj, 1), ([], 0))


class FileSourceTests(AdapterCase):
    def put(self, text):
        (self.repo / ".shit" / "ready.json").write_text(text)

    def read(self):
        return idle.read_file(self.proj, ".shit/ready.json")

    def test_ids_are_sorted_and_workers_counted(self):
        self.put('{"ready": ["b", "a"], "workers": 2}')
        self.assertEqual(self.read(), (["a", "b"], 2))

    def test_each_bad_shape_is_refused(self):
        too_many = json.dumps({"ready": [f"t{n}" for n in range(1001)], "workers": 0})
        for bad in (
            "[]",
            "not json",
            '{"ready": [], "workers": 1e309}',
            '{"ready": "a", "workers": 0}',
            '{"ready": ["A b"], "workers": 0}',
            '{"ready": [], "workers": -1}',
            '{"ready": [], "workers": true}',
            '{"ready": [], "workers": 1.5}',
            '{"ready": ["a", "a"], "workers": 0}',
            '{"ready": [], "workers": 0, "x": 1}',
            too_many,
            '{"ready": [], "workers": 1001}',
            " " * 70000,
        ):
            with self.subTest(bad=bad[:30]):
                self.put(bad)
                with self.assertRaises(ShitError):
                    self.read()

    def test_a_symlink_and_a_missing_file_are_refused(self):
        with self.assertRaises(ShitError):
            self.read()
        (self.repo / "elsewhere.json").write_text('{"ready": [], "workers": 0}')
        os.symlink(self.repo / "elsewhere.json", self.repo / ".shit" / "ready.json")
        with self.assertRaises(ShitError):
            self.read()


class CliTests(AdapterCase):
    def run_cli(self, *argv, mode=None, now=None):
        out, err = io.StringIO(), io.StringIO()
        if mode:
            (self.repo / "config.toml").write_text(
                GOOD + f'\n[idle]\nmode = "{mode}"\n'
            )
        now = BASE.timestamp() + self.clock if now is None else now
        original = idle._clock
        idle._clock = lambda: now
        self.addCleanup(setattr, idle, "_clock", original)
        code = cli_tasks.main(list(argv), cwd=str(self.repo), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def _failure_matrix(self, origin):
        from contextlib import nullcontext

        from shit.errors import PRECONDITION

        self.task("a")
        base = GOOD + '\n[run]\nadapter = "codex"\n[idle]\ndispatch = false\n'
        path = self.repo / "config.toml"
        path.write_text(base)
        expected_code, expected, expected_err = self.run_cli("idle", "check")
        path.write_text(base.replace("dispatch = false", "dispatch = true"))
        if origin == "exporter-unavailable":
            exports = self.repo / ".shit" / "exports"
            exports.mkdir(mode=0o700)
            exports.chmod(0o755)
        if origin == "config-invalid":
            # The idle verdict reads valid settings first; the pass then reads the changed file.
            original = idle.check

            def change_config(*args, **kwargs):
                result = original(*args, **kwargs)
                path.write_text(path.read_text() + "\n[dispatch]\ninvalid_key = true\n")
                return result

            patch = mock.patch.object(idle, "check", side_effect=change_config)
        elif origin == "queue-error":
            patch = mock.patch.object(
                store_queue,
                "status",
                side_effect=ShitError(PRECONDITION, "private exception"),
            )
        elif origin == "internal":
            patch = mock.patch.object(
                dispatch, "dispatch_pass", side_effect=RuntimeError("private exception")
            )
        else:
            patch = nullcontext()
        with patch:
            code, text, err = self.run_cli("idle", "check")
        primary, line = text.rsplit("dispatch (idle): ", 1)
        self.assertEqual((code, primary, err), (expected_code, expected, expected_err))
        self.assertEqual(line, f"not run (reason {origin})\n")
        self.assertNotIn("private exception", text + err)

    def test_idle_queue_error(self):
        self._failure_matrix("queue-error")

    def test_idle_exporter_unavailable(self):
        self._failure_matrix("exporter-unavailable")

    def test_idle_config_invalid(self):
        self._failure_matrix("config-invalid")

    def test_idle_internal(self):
        self._failure_matrix("internal")

    def test_idle_dispatch_opt_in_bounds_and_inflight(self):
        for name in ("a", "b", "c"):
            self.task(name)
        exported = []
        factory = lambda p, d: lambda task, lease: exported.append(task)
        with mock.patch.object(dispatch, "exporter_factory_hook", factory):
            code, text, _ = self.run_cli("idle", "check")
            self.assertEqual(
                (code, text),
                (
                    0,
                    "idle: 3 ready, 0 of 6 workers running; dispatch ready work before ending the turn\n",
                ),
            )
            self.assertEqual(exported, [])
            (self.repo / "config.toml").write_text(
                GOOD + "\n[idle]\ndispatch = true\n[dispatch]\nlimit = 1\n"
            )
            code, text, _ = self.run_cli("idle", "check")
            self.assertEqual(code, 0)
            self.assertEqual(len(exported), 1)
            self.assertIn("dispatch (idle): exported=1", text)
            exported.clear()
            code, text, _ = self.run_cli("idle", "check")
            self.assertEqual(code, 0)
            self.assertEqual(exported, [])
            self.assertNotIn("dispatch (idle):", text)

    def test_file_source_never_dispatches_even_if_forced(self):
        settings = config.parse(GOOD)
        settings["idle"].update(
            source="file", dispatch=True, ready_file=".shit/ready.json"
        )
        (self.repo / ".shit" / "ready.json").write_text(
            '{"ready": ["a"], "workers": 0}'
        )
        with (
            mock.patch.object(idle, "load_settings", return_value=settings),
            mock.patch.object(dispatch, "run_configured_pass") as run,
        ):
            code, text, _ = self.run_cli("idle", "check")
        self.assertEqual(code, 0)
        self.assertIn("dispatch (idle): not run (reason source-file)\n", text)
        run.assert_not_called()

    def test_idle_dispatch_no_ready_and_error(self):
        (self.repo / "config.toml").write_text(GOOD + "\n[idle]\ndispatch = true\n")
        with mock.patch.object(dispatch, "exporter_factory_hook") as factory:
            self.assertEqual(self.run_cli("idle", "check")[:2], (0, ""))
            factory.assert_not_called()
        self.task("a")
        with mock.patch.object(
            dispatch, "run_configured_pass", side_effect=RuntimeError("secret")
        ):
            code, text, _ = self.run_cli(
                "idle", "check", "--hook", "--owner-answered", mode=None
            )
        self.assertEqual(code, 0)
        verdict, line = text.splitlines()
        self.assertIn("systemMessage", json.loads(verdict))
        self.assertEqual(line, "dispatch (idle): not run (reason internal)")
        self.assertNotIn("secret", text)

    def test_ready_prints_ids_and_json(self):
        self.task("a-task")
        self.task("b-task")
        self.claim("b-task")
        self.assertEqual(self.run_cli("ready")[:2], (0, "a-task\n"))
        code, text, _ = self.run_cli("ready", "--json")
        data = json.loads(text)
        self.assertEqual((code, data["ready"], data["workers"]), (0, ["a-task"], 1))
        self.assertEqual(data["state_hash"], idle.state_hash(["a-task"], 1))

    def test_check_in_warn_mode_names_counts_and_exits_zero(self):
        self.task("a-task")
        want = "idle: 1 ready, 0 of 6 workers running; dispatch ready work before ending the turn\n"
        self.assertEqual(self.run_cli("idle", "check")[:2], (0, want))
        self.assertFalse((self.repo / ".shit" / "idle-state.json").exists())

    def test_check_prints_nothing_when_not_idle(self):
        self.assertEqual(self.run_cli("idle", "check")[:2], (0, ""))

    def test_hook_output_is_one_json_object(self):
        self.task("a-task")
        _, text, _ = self.run_cli("idle", "check", "--hook")
        self.assertEqual(
            json.loads(text),
            {"systemMessage": idle.evaluate(CFG, ["a"], 0, {}, 0, True).text},
        )

    def test_block_mode_blocks_once_then_debounces_and_stores_a_private_state_file(
        self,
    ):
        self.task("a-task")
        _, text, _ = self.run_cli(
            "idle", "check", "--hook", "--owner-answered", mode="block", now=1000
        )
        self.assertEqual(json.loads(text)["decision"], "block")
        path = self.repo / ".shit" / "idle-state.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        _, text, _ = self.run_cli(
            "idle", "check", "--hook", "--owner-answered", now=2000
        )
        self.assertEqual(list(json.loads(text)), ["systemMessage"])
        self.assertNotIn("a-task", path.read_text())  # counts and a hash only

    def test_block_mode_without_the_owner_flag_only_warns(self):
        self.task("a-task")
        _, text, _ = self.run_cli("idle", "check", "--hook", mode="block", now=1000)
        self.assertEqual(list(json.loads(text)), ["systemMessage"])

    def test_a_non_finite_number_in_the_state_file_is_refused(self):
        self.assertFalse(idle._number(float("inf")))
        for text in (
            '{"last_block": 1e309}',
            '{"degraded_at": 1e309}',
            '{"blocks": [1e309]}',
        ):
            with self.subTest(text=text):
                (self.repo / ".shit" / "idle-state.json").write_text(text)
                with self.assertRaises(ShitError):
                    idle.load_state(self.proj)

    def test_a_failure_fails_open_and_the_notice_comes_once_an_hour(self):
        (self.repo / "config.toml").write_text("not toml [")
        notice = "idle: DEGRADED (the idle rule was not checked)\n"
        self.assertEqual(self.run_cli("idle", "check", now=1000)[:2], (0, notice))
        self.assertEqual(self.run_cli("idle", "check", now=1100)[:2], (0, ""))
        self.assertEqual(self.run_cli("idle", "check", now=4700)[:2], (0, notice))

    def test_ready_reports_a_failure_with_the_fixed_exit_code(self):
        (self.repo / "config.toml").write_text("not toml [")
        code, _, err = self.run_cli("ready")
        self.assertEqual((code, "not toml" in err), (3, False))

    def test_unknown_argument_is_a_usage_error(self):
        self.assertEqual(self.run_cli("idle", "check", "--bogus")[0], 2)

    def test_a_file_source_feeds_both_commands(self):
        (self.repo / ".shit" / "ready.json").write_text(
            '{"ready": ["x-1"], "workers": 1}'
        )
        (self.repo / "config.toml").write_text(
            GOOD + '\n[idle]\nsource = "file"\nready_file = ".shit/ready.json"\n'
        )
        self.assertEqual(self.run_cli("ready")[:2], (0, "x-1\n"))
        self.assertIn("1 ready, 1 of 6", self.run_cli("idle", "check")[1])


class EventDrivenGuardTests(unittest.TestCase):
    """The policy never polls: no timer, thread, sleep, subprocess or network import (negative case included)."""

    BANNED = frozenset(
        {
            "threading",
            "sched",
            "subprocess",
            "socket",
            "asyncio",
            "signal",
            "multiprocessing",
        }
    )

    def offences(self, source):
        found = []
        for node in ast.walk(ast.parse(source)):
            names = (
                [a.name.split(".")[0] for a in node.names]
                if isinstance(node, ast.Import)
                else []
            )
            if isinstance(node, ast.ImportFrom) and node.module:
                names.append(node.module.split(".")[0])
            found += [n for n in names if n in self.BANNED]
            if isinstance(node, ast.Attribute) and node.attr == "sleep":
                found.append("sleep")
        return found

    def test_the_module_is_clean(self):
        source = (ROOT / "shit" / "idle.py").read_text()
        self.assertTrue(source)
        self.assertEqual(self.offences(source), [])

    def test_the_guard_bites(self):
        self.assertEqual(
            self.offences("import threading\nimport time\ntime.sleep(1)\n"),
            ["threading", "sleep"],
        )

    def test_the_output_has_no_record_text_path(self):
        source = (ROOT / "shit" / "idle.py").read_text()
        self.assertIsNone(re.search(r"\btitle\b|\bsummary\b", source))


if __name__ == "__main__":
    unittest.main()
