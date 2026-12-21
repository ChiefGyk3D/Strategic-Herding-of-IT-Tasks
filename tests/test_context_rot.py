"""Portable Stop advisory contract."""

import fcntl
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from _bootstrap import ROOT, make_git_dir
from test_config import GOOD

from shit import config
from shit import context_rot as rot
from shit.errors import ContractError


def settings(**changes):
    return rot.validate_config(
        {"enabled": True, "warn_first": False, "consecutive_hits": 1, **changes}
    )


class Monitor(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.state = self.root / "state"
        self.path = self.root / "events"
        self.event = {
            "session_id": "private-session",
            "stop_id": "private-stop",
            "turns": 120,
            "context_tokens": 120000,
            "prompt": "private-prompt",
        }

    def check(self, cfg=None, **changes):
        return rot.check(
            self.event | changes, cfg or settings(), state_dir=self.state, now=42
        )

    def observe(self, **changes):
        self.path.chmod(0o600)
        return rot.read_observations(
            {"transcript_path": str(self.path)},
            settings(**changes),
            deadline=time.monotonic() + 1,
        )

    def test_disabled_no_io(self):
        cfg = config.parse(GOOD)["context_rot"]
        self.assertFalse(cfg["enabled"])
        with (
            patch.object(rot, "_locked") as lock,
            patch.object(rot, "read_observations") as read,
        ):
            self.assertEqual(self.check(cfg), {"status": "disabled"})
            lock.assert_not_called()
            read.assert_not_called()
        with patch.object(rot, "_settings", return_value=cfg):
            source = io.StringIO("unread")
            self.assertEqual(rot.main([], stdin=source), 0)
            self.assertEqual(source.tell(), 0)

    def test_weighted_boundary(self):
        cfg = config.parse(
            GOOD
            + """
[context_rot.split]
signals = ["turns", "compactions"]
weights = {turns=0.6, compactions=0.4}
thresholds = [100, 2]
suggest_score = 0.8
"""
        )["context_rot"]
        self.assertEqual(rot.score({"turns": 150, "compactions": 1}, cfg)["split"], 0.8)
        self.assertLess(rot.score({"turns": 99, "compactions": 1}, cfg)["split"], 0.8)

    def test_invalid_settings(self):
        for value in (
            "enabled=1",
            "max_scan_bytes=0",
            "scan_timeout_ms=true",
            "unexpected=1",
            "split.weights=[0.9]",
            "split.thresholds=[0]",
            "compact.warn_score=nan",
            "compact.warn_score=inf",
            "compact.warn_score=-inf",
            "split.reset_score=0.8",
            'split.signals=["prompt"]',
        ):
            with self.subTest(value=value), self.assertRaises(ContractError):
                config.parse(GOOD + "\n[context_rot]\n" + value)

    def test_nonfinite_event_constants(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            data = json.dumps(self.event | {"metadata": float(value)})
            out, err = io.StringIO(), io.StringIO()
            with (
                self.subTest(value=value),
                patch.object(rot, "_settings", return_value=settings()),
                patch.object(rot, "check") as check,
            ):
                self.assertEqual(
                    rot.main([], stdin=io.StringIO(data), stdout=out, stderr=err), 0
                )
                check.assert_not_called()
                self.assertEqual(out.getvalue(), "")
                self.assertIn("degraded", err.getvalue())

    def test_nonfinite_transcript_constants(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            self.path.write_text('{"type":"user","metadata":' + value + "}")
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ValueError, "non-finite JSON constant"),
            ):
                self.observe()

    def test_nonfinite_saved_state_constants(self):
        self.check()
        (file,) = self.state.iterdir()
        state = json.loads(file.read_text())
        with rot._locked(self.state) as directory:
            for value in ("NaN", "Infinity", "-Infinity"):
                state["split"]["last"] = float(value)
                file.write_text(json.dumps(state))
                with (
                    self.subTest(value=value),
                    self.assertRaisesRegex(ValueError, "non-finite JSON constant"),
                ):
                    rot._load(directory, file.name)

    def test_unknown_is_not_zero_or_bytes(self):
        self.path.write_text(
            json.dumps({"type": "assistant", "message": {"content": "x" * 500}})
        )
        obs = self.observe()
        self.assertGreater(obs["transcript_bytes"], 500)
        self.assertIsNone(obs["context_tokens"])
        self.assertIsNone(rot.score(obs, settings())["compact"])
        self.assertEqual(rot.score({"context_tokens": 0}, settings())["compact"], 0)

    def test_human_turns_and_usage(self):
        row = {"type": "user", "message": {"content": "compact"}}
        rows = [
            row,
            row | {"isMeta": True},
            row | {"isSidechain": True},
            row | {"origin": {"kind": "peer"}},
            row | {"message": {"content": [{"type": "tool_result"}]}},
            {"type": "system", "subtype": "compact_boundary"},
            {"type": "assistant", "message": {"usage": {"input_tokens": 1}}},
            {
                "type": "assistant",
                "message": {
                    "usage": {"input_tokens": 50, "cache_read_input_tokens": 10}
                },
            },
        ]
        self.path.write_text("\n".join(map(json.dumps, rows)))
        obs = self.observe()
        self.assertEqual(
            (obs["turns"], obs["compactions"], obs["context_tokens"]), (1, 1, 60)
        )

    def test_split_precedes_compact(self):
        action, state = rot.evaluate({"compact": 1, "split": 1}, {}, settings(), now=1)
        self.assertEqual(action, "SPLIT")
        self.assertIsNone(
            rot.evaluate({"compact": 1, "split": 1}, state, settings(), now=2)[0]
        )
        self.assertEqual(
            rot.evaluate({"compact": 1, "split": 0}, {}, settings(), now=2)[0],
            "COMPACT",
        )

    def test_consecutive_hits_and_warn_first(self):
        cfg = settings(consecutive_hits=2, warn_first=True, cooldown_seconds=0)
        state = {}
        for i, (score, expected) in enumerate(
            [(1, None), (None, None), (1, None), (1, "WARN_SPLIT"), (1, "SPLIT")]
        ):
            action, state = rot.evaluate({"split": score}, state, cfg, now=i)
            self.assertEqual(action, expected)

    def test_cooldown_and_reset_both_required(self):
        cfg = settings(cooldown_seconds=10)
        state = {}
        for now, value, expected in [
            (0, 1, "SPLIT"),
            (11, None, None),
            (12, 0.5, None),
            (13, 1, None),
            (14, 0.4, None),
            (15, 1, "SPLIT"),
            (16, 0, None),
            (17, 1, None),
            (25, 1, "SPLIT"),
        ]:
            action, state = rot.evaluate({"split": value}, state, cfg, now=now)
            self.assertEqual(action, expected)

    def test_duplicate_stop(self):
        cfg = settings(consecutive_hits=2)
        self.assertNotIn("systemMessage", self.check(cfg))
        (file,) = self.state.iterdir()
        before = file.read_bytes()
        self.assertEqual(self.check(cfg)["status"], "duplicate")
        self.assertEqual(file.read_bytes(), before)
        self.assertIn("systemMessage", self.check(cfg, stop_id="next"))

    def test_repeated_observations_without_stop_id_advance_hits(self):
        cfg = settings(consecutive_hits=2)
        event = {k: v for k, v in self.event.items() if k != "stop_id"}
        first = rot.check(event, cfg, state_dir=self.state, now=42)
        self.assertEqual(first["status"], "ok")
        self.assertNotIn("systemMessage", first)
        second = rot.check(event, cfg, state_dir=self.state, now=43)
        self.assertEqual(second["status"], "ok")
        self.assertIn("systemMessage", second)

    def test_state_directory_cap_evicts_oldest_sessions(self):
        cfg = settings(consecutive_hits=1)
        for idx in range(rot._MAX_STATE_FILES + 10):
            res = self.check(cfg, session_id=f"session-{idx}", stop_id=f"stop-{idx}")
            self.assertEqual(res["status"], "ok")
        files = list(self.state.iterdir())
        self.assertEqual(len(files), rot._MAX_STATE_FILES)

    def test_unsafe_state(self):
        self.state.mkdir(mode=0o700)
        self.state.chmod(0o755)
        self.assertEqual(self.check()["status"], "degraded")
        self.state.chmod(0o700)
        self.check()
        (file,) = self.state.iterdir()
        file.write_text('{"unexpected":"private"}')
        self.assertEqual(self.check()["status"], "degraded")
        file.unlink()
        file.symlink_to(self.path)
        self.assertEqual(self.check()["status"], "degraded")
        self.assertFalse(self.path.exists())

    def test_lock_contention(self):
        self.state.mkdir(mode=0o700)
        fd = os.open(self.state, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            start = time.monotonic()
            self.assertEqual(self.check()["status"], "degraded")
            self.assertLess(time.monotonic() - start, 0.2)
        finally:
            os.close(fd)

    def test_bounded_tail_and_deadline(self):
        line = b'{"type":"user","message":{"content":"x"}}\n'
        self.path.write_bytes(line * 100)
        with patch.object(os, "pread", wraps=os.pread) as read:
            obs = self.observe(max_scan_bytes=len(line) + 1)
            self.assertEqual(obs["turns"], 1)
            self.assertTrue(obs["partial"])
            self.assertLessEqual(
                sum(c.args[1] for c in read.call_args_list), len(line) + 1
            )
        with patch.object(os, "pread") as read, self.assertRaises(TimeoutError):
            rot.read_observations(
                {"transcript_path": str(self.path)}, settings(), deadline=0
            )
        read.assert_not_called()

    def partial_check(self, **changes):
        line = b'{"type":"user","message":{"content":"x"}}\n'
        self.path.write_bytes(line * 2)
        self.path.chmod(0o600)
        cfg = settings(
            max_scan_bytes=len(line) + 1, warn_first=True, cooldown_seconds=0
        )
        return self.check(
            cfg, transcript_path=str(self.path), context_tokens=0, **changes
        )

    def test_partial_explicit_turns_warn(self):
        result = self.partial_check(turns=85)
        self.assertEqual(result["status"], "degraded")
        self.assertAlmostEqual(result["scores"]["split"], 85 / 120)
        self.assertIn("handoff", result["systemMessage"])

    def test_partial_explicit_zero_rearms(self):
        self.assertIn("systemMessage", self.partial_check(turns=120))
        reset = self.partial_check(turns=0, stop_id="reset")
        self.assertEqual(reset["scores"]["split"], 0.0)
        self.assertIn("systemMessage", self.partial_check(turns=85, stop_id="next"))

    def test_partial_missing_or_invalid_turns_stay_unknown(self):
        del self.event["turns"]
        for changes in ({}, {"turns": -1}, {"turns": "0"}):
            with self.subTest(changes=changes):
                self.assertIsNone(self.partial_check(**changes)["scores"]["split"])

    def test_transcript_line_limit_before_parse(self):
        line = b'{"type":"assistant","context_tokens":1}'
        self.path.write_bytes(line.ljust(256 * 1024) + b"\n")
        self.assertEqual(self.observe()["context_tokens"], 1)
        self.path.write_bytes(line.ljust(256 * 1024 + 1))
        with patch.object(json, "loads") as parse:
            self.assertEqual(
                self.check(transcript_path=str(self.path)), {"status": "degraded"}
            )
            parse.assert_not_called()
        self.assertFalse(list(self.state.iterdir()))

    def test_deadline_after_chunk_read(self):
        line = b'{"type":"user"}'

        def slow_read(*args):
            clock.return_value = 2
            return line

        with (
            patch.object(time, "monotonic", return_value=0) as clock,
            patch.object(os, "pread", side_effect=slow_read),
            self.assertRaises(TimeoutError),
        ):
            next(rot._lines(-1, 0, len(line), 1))

    def test_deadline_after_parse(self):
        self.path.write_bytes(b'{"type":"user"}')
        self.path.chmod(0o600)

        def slow_parse(data):
            clock.return_value = 2
            return {"type": "user"}

        with (
            patch.object(time, "monotonic", return_value=0) as clock,
            patch.object(rot, "_parse", side_effect=slow_parse),
            patch.object(rot, "is_human_turn_start") as classify,
            self.assertRaises(TimeoutError),
        ):
            rot._scan(str(self.path), 1024, 1)
        classify.assert_not_called()

    def test_unsafe_transcript(self):
        os.mkfifo(self.path)
        link = self.root / "link"
        link.symlink_to(self.path)
        for path in (self.path, link, "relative", self.root / ".." / "events"):
            self.assertEqual(
                self.check(transcript_path=str(path))["status"], "degraded"
            )

    def test_stop_times_out_on_open_pipe(self):
        make_git_dir(self.root / ".git")
        (self.root / "config.toml").write_text(GOOD + "\n[context_rot]\nenabled=true\n")
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as source, os.fdopen(writer, "wb") as sink:
            # Keep the writer open after the first readable chunk.
            sink.write(json.dumps(self.event).encode())
            sink.flush()
            run = subprocess.run(
                [sys.executable, "-B", "-m", "shit", "context-rot", "--stop"],
                stdin=source,
                cwd=self.root,
                env={
                    **os.environ,
                    "PYTHONPATH": str(ROOT),
                    "SHIT_CONTEXT_ROT_STATE_DIR": str(self.state),
                },
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )
            self.assertTrue(os.get_blocking(reader))
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("degraded", run.stderr)
        self.assertNotIn("private", run.stderr)
        self.assertFalse(self.state.exists())

    def test_redirected_stdin_byte_cap(self):
        self.path.write_bytes(json.dumps(self.event).encode().ljust((1 << 20) + 1))
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(rot, "_settings", return_value=settings()),
            patch.dict(os.environ, {"SHIT_CONTEXT_ROT_STATE_DIR": str(self.state)}),
            self.path.open("rb") as source,
        ):
            code = rot.main(["--stop"], stdin=source, stdout=out, stderr=err)
            self.assertTrue(os.get_blocking(source.fileno()))
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("degraded", err.getvalue())
        self.assertFalse(self.state.exists())

    def test_stop_stdin_byte_cap(self):
        event = json.dumps(self.event | {"prompt": "privateé"}, ensure_ascii=False)
        at_limit = event.encode().ljust(1 << 20)
        with (
            patch.object(rot, "_settings", return_value=settings()),
            patch.dict(os.environ, {"SHIT_CONTEXT_ROT_STATE_DIR": str(self.state)}),
        ):
            for data, expected in [(at_limit + b" ", 1), (at_limit, 0)]:
                for source in (io.BytesIO(data), io.StringIO(data.decode())):
                    with self.subTest(size=len(data), stream=type(source).__name__):
                        out, err = io.StringIO(), io.StringIO()
                        code = rot.main(
                            ["--stop"], stdin=source, stdout=out, stderr=err
                        )
                        self.assertEqual(code, expected)
                        self.assertNotIn("private", out.getvalue() + err.getvalue())
                        if expected:
                            self.assertEqual(out.getvalue(), "")
                            self.assertIn("degraded", err.getvalue())
                            self.assertFalse(self.state.exists())

    def test_stop_never_blocks_or_echoes(self):
        with (
            patch.object(rot, "_settings", return_value=settings()),
            patch.dict(os.environ, {"SHIT_CONTEXT_ROT_STATE_DIR": str(self.state)}),
        ):
            for args, data, expected in [
                ([], json.dumps(self.event), 0),
                (["--stop"], "private", 0),
                (["--health"], "private", 1),
            ]:
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(
                    rot.main(args, stdin=io.StringIO(data), stdout=out, stderr=err),
                    expected,
                )
                self.assertNotIn("private", out.getvalue() + err.getvalue())
                if not args:
                    message = json.loads(out.getvalue())
                    self.assertEqual(set(message), {"systemMessage"})
                    self.assertNotIn(chr(0x2014), message["systemMessage"])
                else:
                    self.assertIn("degraded", err.getvalue())

    def test_private_independent_sessions(self):
        for session in ("private-one", "private-two"):
            self.assertIn("systemMessage", self.check(session_id=session))
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        self.assertEqual(len(list(self.state.iterdir())), 2)
        for file in self.state.iterdir():
            self.assertRegex(file.name, r"^[0-9a-f]{64}\.json$")
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            self.assertNotIn("private", file.read_text())

    def test_health_does_not_consume_stop(self):
        with (
            patch.object(rot, "_settings", return_value=settings()),
            patch.dict(os.environ, {"SHIT_CONTEXT_ROT_STATE_DIR": str(self.state)}),
        ):
            out = io.StringIO()
            code = rot.main(
                ["--health"], stdin=io.StringIO(json.dumps(self.event)), stdout=out
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["scores"]["split"], 1)
            self.assertIn("systemMessage", self.check())
            before = next(self.state.iterdir()).read_bytes()
            self.assertEqual(self.check(stop_hook_active=True)["status"], "ignored")
            self.assertEqual(next(self.state.iterdir()).read_bytes(), before)

    def test_real_command(self):
        make_git_dir(self.root / ".git")
        (self.root / "config.toml").write_text(
            GOOD
            + "\n[context_rot]\nenabled=true\nwarn_first=false\nconsecutive_hits=1\n"
        )
        run = subprocess.run(
            [sys.executable, "-B", "-m", "shit", "context-rot"],
            input=json.dumps(self.event),
            cwd=self.root,
            env={
                **os.environ,
                "PYTHONPATH": str(ROOT),
                "SHIT_CONTEXT_ROT_STATE_DIR": str(self.state),
            },
            text=True,
            capture_output=True,
            timeout=5,
            check=True,
        )
        self.assertEqual(run.stderr, "")
        self.assertIn("handoff", json.loads(run.stdout)["systemMessage"])

    def test_invalid_schema_settings(self):
        for value in (
            'schema="claude"',
            'schema.unknown="x"',
            'schema.type_path=""',
            'schema.type_path="a..b"',
            'schema.usage_path="a/b"',
            'schema.timestamp_path="a.b.c.d.e.f.g.h.i"',
            "schema.human_types=[]",
            'schema.human_types=["user","user"]',
            'schema.human_types=[" user"]',
            'schema.human_types=["bad\\nlabel"]',
            "schema.usage_fields=[]",
            'schema.usage_fields=["a.b"]',
            'schema.compaction_subtype_path=""\nschema.compaction_subtypes=["x"]',
            'schema.compaction_subtype_path="kind"\nschema.compaction_subtypes=[]',
        ):
            with self.subTest(value=value), self.assertRaises(ContractError):
                config.parse(GOOD + "\n[context_rot]\n" + value)

    def test_custom_schema_codex_style(self):
        cfg = config.parse(
            GOOD
            + """
[context_rot]
enabled = true
warn_first = false
consecutive_hits = 1

[context_rot.split]
signals = ["turns", "compactions", "elapsed_minutes"]
thresholds = [10, 2, 60]

[context_rot.compact]
signals = ["context_tokens"]
thresholds = [50000]

[context_rot.schema]
type_path = "payload.type"
human_types = ["user_message"]
assistant_types = ["token_count"]
usage_path = "payload.info.last_token_usage"
usage_fields = ["input_tokens", "cached_input_tokens"]
compaction_types = ["context_compacted"]
timestamp_path = "timestamp"
"""
        )["context_rot"]
        rows = [
            {
                "timestamp": "2026-12-21T00:00:00Z",
                "type": "event_msg",
                "payload": {"type": "user_message", "message": "hello"},
            },
            {
                "timestamp": "2026-12-21T00:15:00Z",
                "type": "event_msg",
                "payload": {
                    "type": "token_count",
                    "info": {
                        "last_token_usage": {
                            "input_tokens": 35000,
                            "cached_input_tokens": 15000,
                        }
                    },
                },
            },
            {
                "timestamp": "2026-12-21T00:30:00Z",
                "type": "event_msg",
                "payload": {"type": "context_compacted"},
            },
        ]
        self.path.write_text("\n".join(map(json.dumps, rows)))
        self.path.chmod(0o600)
        obs = rot.read_observations(
            {"transcript_path": str(self.path)},
            cfg,
            deadline=time.monotonic() + 1,
        )
        self.assertEqual(obs["turns"], 1)
        self.assertEqual(obs["compactions"], 1)
        self.assertEqual(obs["context_tokens"], 50000)
        self.assertAlmostEqual(obs["elapsed_minutes"], 30.0)
        scores = rot.score(obs, cfg)
        self.assertEqual(scores["compact"], 1.0)
        self.assertAlmostEqual(scores["split"], (0.1 + 0.5 + 0.5) / 3)

    def test_custom_schema_content_subtypes_and_ms_timestamps(self):
        cfg = config.parse(
            GOOD
            + """
[context_rot]
enabled = true

[context_rot.schema]
type_path = "role"
human_types = ["human", "user"]
content_path = "content"
assistant_types = ["model"]
context_tokens_path = "metrics.context_tokens"
compaction_types = ["event"]
compaction_subtype_path = "event_kind"
compaction_subtypes = ["compacted"]
timestamp_path = "meta.created_at"
"""
        )["context_rot"]
        base_ms = 1_700_000_000_000
        rows = [
            {"role": "human", "content": "start", "meta": {"created_at": base_ms}},
            {
                "role": "user",
                "content": [{"type": "tool_result"}],
                "meta": {"created_at": base_ms + 60_000},
            },
            {
                "role": "user",
                "content": [{"type": "input_text", "text": "follow-up"}],
                "meta": {"created_at": base_ms + 120_000},
            },
            {
                "role": "model",
                "metrics": {"context_tokens": 95000},
                "meta": {"created_at": base_ms + 1_800_000},
            },
            {
                "role": "event",
                "event_kind": "other",
                "meta": {"created_at": base_ms + 2_400_000},
            },
            {
                "role": "event",
                "event_kind": "compacted",
                "meta": {"created_at": base_ms + 3_600_000},
            },
        ]
        self.path.write_text("\n".join(map(json.dumps, rows)))
        self.path.chmod(0o600)
        obs = rot.read_observations(
            {"transcript_path": str(self.path)},
            cfg,
            deadline=time.monotonic() + 1,
        )
        self.assertEqual(obs["turns"], 2)
        self.assertEqual(obs["compactions"], 1)
        self.assertEqual(obs["context_tokens"], 95000)
        self.assertAlmostEqual(obs["elapsed_minutes"], 60.0)

    def test_elapsed_minutes_from_transcript_timestamps(self):
        cfg = settings(
            split={"signals": ["elapsed_minutes"], "thresholds": [60]},
            compact={"signals": ["elapsed_minutes"], "thresholds": [120]},
        )
        # 2026-12-21T00:00:00Z = 1797811200
        t0 = 1797811200
        rows = [
            {
                "type": "user",
                "timestamp": "2026-12-21T00:00:00Z",
                "message": {"content": "hello"},
            },
            {
                "type": "assistant",
                "timestamp": "2026-12-21T00:30:00+00:00",
                "message": {"usage": {"input_tokens": 100}},
            },
        ]
        self.path.write_text("\n".join(map(json.dumps, rows)))
        self.path.chmod(0o600)
        event = {
            "session_id": "ts-session",
            "stop_id": "stop-1",
            "transcript_path": str(self.path),
        }
        health = rot._run(event, cfg, state_dir=self.state, now=t0 + 3600, health=True)
        self.assertEqual(health["status"], "ok")
        self.assertAlmostEqual(health["scores"]["split"], 1.0)
        self.assertEqual(list(self.state.iterdir()), [])

        res = rot.check(event, cfg, state_dir=self.state, now=t0 + 3600)
        self.assertEqual(res["status"], "ok")
        self.assertIn("handoff", res["systemMessage"])

        # Future transcript timestamp relative to now stays unknown (never negative).
        skew = rot._run(
            event | {"session_id": "skew-session"},
            cfg,
            state_dir=self.state,
            now=t0 - 60,
            health=True,
        )
        self.assertEqual(skew["status"], "degraded")
        self.assertIsNone(skew["scores"]["split"])

        # Naive ISO timestamps without timezone are ignored in health checks.
        self.path.write_text(
            json.dumps(
                {
                    "type": "user",
                    "timestamp": "2026-12-21T00:00:00",
                    "message": {"content": "naive"},
                }
            )
        )
        naive = rot._run(
            event | {"session_id": "naive-session"},
            cfg,
            state_dir=self.state,
            now=t0 + 3600,
            health=True,
        )
        self.assertEqual(naive["status"], "degraded")
        self.assertIsNone(naive["scores"]["split"])

    def test_elapsed_minutes_from_persisted_session_start(self):
        cfg = settings(
            split={"signals": ["elapsed_minutes"], "thresholds": [60]},
            compact={"signals": ["elapsed_minutes"], "thresholds": [120]},
        )
        base = {"session_id": "persisted-elapsed"}
        first = rot.check(base | {"stop_id": "s1"}, cfg, state_dir=self.state, now=1000)
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first["scores"]["split"], 0.0)
        self.assertNotIn("systemMessage", first)

        health = rot._run(
            base | {"stop_id": "s2"}, cfg, state_dir=self.state, now=2800, health=True
        )
        self.assertEqual(health["status"], "ok")
        self.assertAlmostEqual(health["scores"]["split"], 0.5)

        second = rot.check(
            base | {"stop_id": "s2"}, cfg, state_dir=self.state, now=4600
        )
        self.assertEqual(second["status"], "ok")
        self.assertAlmostEqual(second["scores"]["split"], 1.0)
        self.assertIn("handoff", second["systemMessage"])

        # Clock regression below started_at degrades instead of going negative.
        backwards = rot.check(
            base | {"stop_id": "s3"}, cfg, state_dir=self.state, now=500
        )
        self.assertEqual(backwards["status"], "degraded")
        self.assertIsNone(backwards["scores"]["split"])

        # Corrupt started_at in saved state is rejected by _load.
        (file,) = self.state.iterdir()
        saved = json.loads(file.read_text())
        with rot._locked(self.state) as directory:
            for bad in (-1, True, "1000"):
                saved["started_at"] = bad
                file.write_text(json.dumps(saved))
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    rot._load(directory, file.name)

    def test_elapsed_minutes_partial_transcript_tail(self):
        line1 = (
            json.dumps(
                {
                    "type": "user",
                    "timestamp": 1000,
                    "message": {"content": "first-turn-padding-" + "a" * 80},
                }
            ).encode()
            + b"\n"
        )
        line2 = (
            json.dumps(
                {
                    "type": "user",
                    "timestamp": 2000,
                    "message": {"content": "second"},
                }
            ).encode()
            + b"\n"
        )
        self.path.write_bytes(line1 + line2)
        self.path.chmod(0o600)
        cfg = settings(
            max_scan_bytes=len(line2) + 1,
            split={"signals": ["elapsed_minutes"], "thresholds": [60]},
            compact={"signals": ["elapsed_minutes"], "thresholds": [120]},
        )
        event = {
            "session_id": "partial-ts",
            "transcript_path": str(self.path),
        }
        # Below suggest_score from a partial tail without persisted start: stays unknown.
        low = rot.check(event | {"stop_id": "s1"}, cfg, state_dir=self.state, now=2600)
        self.assertEqual(low["status"], "degraded")
        self.assertIsNone(low["scores"]["split"])

        # Above suggest_score even from a partial tail: still advises handoff.
        high = rot.check(event | {"stop_id": "s2"}, cfg, state_dir=self.state, now=6000)
        self.assertEqual(high["status"], "degraded")
        self.assertAlmostEqual(high["scores"]["split"], 1.0)
        self.assertIn("handoff", high["systemMessage"])

        # If session start was persisted before truncation, elapsed_minutes remains exact.
        full_cfg = settings(
            max_scan_bytes=4096,
            split={"signals": ["elapsed_minutes"], "thresholds": [60]},
            compact={"signals": ["elapsed_minutes"], "thresholds": [120]},
        )
        first = rot.check(
            {
                "session_id": "known-start",
                "stop_id": "s1",
                "transcript_path": str(self.path),
            },
            full_cfg,
            state_dir=self.state,
            now=2200,
        )
        self.assertEqual(first["status"], "ok")
        self.assertAlmostEqual(first["scores"]["split"], (2200 - 1000) / 3600)
        later = rot.check(
            {
                "session_id": "known-start",
                "stop_id": "s2",
                "transcript_path": str(self.path),
            },
            cfg,
            state_dir=self.state,
            now=2800,
        )
        self.assertAlmostEqual(later["scores"]["split"], (2800 - 1000) / 3600)

        # Partial transcript without timestamps and no prior start stays unknown.
        no_ts = b'{"type":"user","message":{"content":"x"}}\n'
        self.path.write_bytes(no_ts * 2)
        no_ts_cfg = settings(
            max_scan_bytes=len(no_ts) + 1,
            split={"signals": ["elapsed_minutes"], "thresholds": [60]},
            compact={"signals": ["elapsed_minutes"], "thresholds": [120]},
        )
        unknown = rot.check(
            {
                "session_id": "partial-no-ts",
                "stop_id": "s1",
                "transcript_path": str(self.path),
            },
            no_ts_cfg,
            state_dir=self.state,
            now=5000,
        )
        self.assertEqual(unknown["status"], "degraded")
        self.assertIsNone(unknown["scores"]["split"])
