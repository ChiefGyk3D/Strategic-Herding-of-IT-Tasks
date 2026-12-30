# SPDX-License-Identifier: Apache-2.0
"""Tests for immutable SHA-256-sealed benchmark snapshots and side-by-side diffs (`shit eval`)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
import _netguard

from shit import cli_eval, eval_diff

NOW = dt.datetime(2026, 12, 30, 12, 0, 0, tzinfo=dt.UTC)
GUARD = _netguard.NetGuard()


def setUpModule():
    GUARD.install()


def tearDownModule():
    GUARD.uninstall()


def _write_runs(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=True) for r in rows) + "\n",
        encoding="utf-8",
    )
    os.chmod(path, 0o600)


class EvalDiffTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.work = Path(self._tmp.name).resolve() / "evals"
        self.work.mkdir(mode=0o700)
        self.before_net = len(GUARD.attempts)

        self.base_runs = self.work / "base.jsonl"
        self.cand_runs = self.work / "cand.jsonl"
        _write_runs(
            self.base_runs,
            [
                {
                    "fixture": "triage/c1",
                    "task": "triage",
                    "model": "model-a",
                    "status": "ok",
                    "passed": True,
                    "recall": 1.0,
                    "latency_s": 1.0,
                    "eval_tokens": 100,
                    "call_seconds": 1.0,
                    "cost_usd": 0.001,
                },
                {
                    "fixture": "triage/c2",
                    "task": "triage",
                    "model": "model-a",
                    "status": "ok",
                    "passed": False,
                    "recall": 0.4,
                    "latency_s": 2.0,
                    "eval_tokens": 200,
                    "call_seconds": 2.0,
                    "cost_usd": 0.002,
                },
                {
                    "fixture": "triage/c3",
                    "task": "triage",
                    "model": "model-a",
                    "status": "ok",
                    "passed": True,
                    "recall": 0.9,
                    "latency_s": 1.5,
                    "eval_tokens": 150,
                    "call_seconds": 1.5,
                    "cost_usd": 0.0015,
                },
            ],
        )
        _write_runs(
            self.cand_runs,
            [
                {
                    "fixture": "triage/c1",
                    "task": "triage",
                    "model": "model-b",
                    "status": "ok",
                    "passed": False,
                    "recall": 0.5,
                    "latency_s": 0.8,
                    "eval_tokens": 120,
                    "call_seconds": 0.8,
                    "cost_usd": 0.0012,
                    "reasons": ["missed-tag"],
                },
                {
                    "fixture": "triage/c2",
                    "task": "triage",
                    "model": "model-b",
                    "status": "ok",
                    "passed": True,
                    "recall": 1.0,
                    "latency_s": 1.2,
                    "eval_tokens": 180,
                    "call_seconds": 1.2,
                    "cost_usd": 0.0018,
                },
                {
                    "fixture": "triage/c3",
                    "task": "triage",
                    "model": "model-b",
                    "status": "busy",
                    "passed": False,
                    "recall": None,
                    "latency_s": None,
                },
            ],
        )

    def tearDown(self):
        self.assertEqual(GUARD.attempts[self.before_net :], [])

    def test_snapshot_seal_immutability_and_diff_with_busy_inconclusive(self):
        snap_a = self.work / "snap-a.json"
        snap_b = self.work / "snap-b.json"

        out_a, err_a = io.StringIO(), io.StringIO()
        code_a = cli_eval.main(
            [
                "snapshot",
                "--runs",
                str(self.base_runs),
                "--out",
                str(snap_a),
                "--quant",
                "q4",
                "--context-length",
                "8192",
                "--json",
            ],
            now=NOW,
            out=out_a,
            err=err_a,
        )
        self.assertEqual((code_a, err_a.getvalue()), (0, ""))
        self.assertEqual(stat.S_IMODE(snap_a.stat().st_mode), 0o600)
        doc_a = json.loads(out_a.getvalue())
        self.assertEqual(doc_a["command"], "shit eval snapshot")
        self.assertEqual(doc_a["format"], eval_diff.SNAPSHOT_FORMAT)

        # Immutable no-clobber by default
        out_dup, err_dup = io.StringIO(), io.StringIO()
        code_dup = cli_eval.main(
            ["snapshot", "--runs", str(self.base_runs), "--out", str(snap_a)],
            now=NOW,
            out=out_dup,
            err=err_dup,
        )
        self.assertEqual(code_dup, 3)

        # Explicit --overwrite succeeds
        code_ov = cli_eval.main(
            [
                "snapshot",
                "--runs",
                str(self.base_runs),
                "--out",
                str(snap_a),
                "--overwrite",
            ],
            now=NOW,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        self.assertEqual(code_ov, 0)

        code_b = cli_eval.main(
            [
                "snapshot",
                "--runs",
                str(self.cand_runs),
                "--out",
                str(snap_b),
                "--quant",
                "q8",
                "--context-length",
                "16384",
            ],
            now=NOW,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        self.assertEqual(code_b, 0)

        # Diff classifies busy case c3 as inconclusive (NOT a regression)
        diff_out = self.work / "diff.json"
        out_d, err_d = io.StringIO(), io.StringIO()
        code_d = cli_eval.main(
            [
                "diff",
                str(snap_a),
                str(snap_b),
                "--fail-on-regression",
                "--out",
                str(diff_out),
                "--json",
            ],
            now=NOW,
            out=out_d,
            err=err_d,
        )
        self.assertEqual(code_d, 14)
        self.assertEqual(stat.S_IMODE(diff_out.stat().st_mode), 0o600)
        payload = json.loads(out_d.getvalue())
        self.assertEqual(payload["command"], "shit eval diff")
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["counts"]["regressions"], 1)
        self.assertEqual(payload["counts"]["improvements"], 1)
        self.assertEqual(payload["counts"]["inconclusive"], 1)
        self.assertEqual([c["case_id"] for c in payload["regressions"]], ["triage/c1"])
        self.assertEqual([c["case_id"] for c in payload["improvements"]], ["triage/c2"])
        c3 = next(c for c in payload["cases"] if c["case_id"] == "triage/c3")
        self.assertEqual(c3["status"], "inconclusive")

    def test_tampered_or_stripped_snapshot_fails_closed(self):
        snap_path = self.work / "sealed.json"
        doc = eval_diff.build_snapshot_doc(self.base_runs, now=NOW)
        eval_diff.write_snapshot(snap_path, doc)

        # Tampered digest
        bad_digest = dict(doc)
        bad_digest["snapshot_sha256"] = "0" * 64
        tampered = self.work / "tampered.json"
        tampered.write_text(json.dumps(bad_digest), encoding="utf-8")
        os.chmod(tampered, 0o600)
        with self.assertRaises(eval_diff.EvalDiffError):
            eval_diff.load_snapshot(tampered)

        # Stripped snapshot_sha256
        no_sha = {k: v for k, v in doc.items() if k != "snapshot_sha256"}
        stripped1 = self.work / "no-sha.json"
        stripped1.write_text(json.dumps(no_sha), encoding="utf-8")
        os.chmod(stripped1, 0o600)
        with self.assertRaises(eval_diff.EvalDiffError):
            eval_diff.load_snapshot(stripped1)

        # Stripped BOTH format and snapshot_sha256
        no_both = {
            k: v for k, v in doc.items() if k not in ("format", "snapshot_sha256")
        }
        stripped2 = self.work / "no-both.json"
        stripped2.write_text(json.dumps(no_both), encoding="utf-8")
        os.chmod(stripped2, 0o600)
        with self.assertRaises(eval_diff.EvalDiffError):
            eval_diff.load_snapshot(stripped2)

        # Snapshot-shaped object smuggled as JSONL line
        smuggled = self.work / "smuggled.jsonl"
        smuggled.write_text(json.dumps(no_both) + "\n", encoding="utf-8")
        os.chmod(smuggled, 0o600)
        with self.assertRaises(eval_diff.EvalDiffError):
            eval_diff.load_snapshot(smuggled)

    def test_duplicate_case_id_rejected(self):
        dup = self.work / "dup.jsonl"
        _write_runs(
            dup,
            [
                {
                    "fixture": "triage/c1",
                    "task": "triage",
                    "model": "m",
                    "passed": True,
                },
                {
                    "fixture": "triage/c1",
                    "task": "triage",
                    "model": "m",
                    "passed": False,
                },
            ],
        )
        with self.assertRaises(eval_diff.EvalDiffError):
            eval_diff.load_snapshot(dup)

    def test_refuses_symlinks_and_parent_traversal_on_read_and_write(self):
        sym = self.work / "link.json"
        os.symlink(self.base_runs, sym)
        with self.assertRaises(eval_diff.EvalDiffError):
            eval_diff.load_snapshot(sym)
        with self.assertRaises(eval_diff.EvalDiffError):
            eval_diff.write_text_private(sym, "nope\n", overwrite=True)
        with self.assertRaises(eval_diff.EvalDiffError):
            eval_diff.write_text_private(Path("../escape.json"), "nope\n")

    def test_huge_integer_metrics_never_raise_overflow(self):
        # R1-03: 1,000-digit int metrics normalize cleanly to None without OverflowError
        huge = 10**1000
        runs = self.work / "huge.jsonl"
        _write_runs(
            runs,
            [
                {
                    "fixture": "triage/h1",
                    "task": "triage",
                    "model": "m",
                    "status": "ok",
                    "passed": True,
                    "recall": huge,
                    "latency_s": huge,
                    "call_seconds": huge,
                    "cost_usd": huge,
                }
            ],
        )
        snap = eval_diff.load_snapshot(runs)
        self.assertEqual(len(snap.cases), 1)
        case = snap.cases[0]
        self.assertIsNone(case.recall)
        self.assertIsNone(case.latency_s)
        self.assertIsNone(case.call_seconds)
        self.assertIsNone(case.cost_usd)

    def test_concurrent_mkdir_race_reopens_and_validates_directory(self):
        # R1-05: FileExistsError on concurrent os.mkdir reopens and validates the dir
        from unittest import mock

        target = self.work / "raced_dir" / "out.json"
        real_mkdir = os.mkdir

        def racing_mkdir(part, mode=0o777, *, dir_fd=None):
            real_mkdir(part, 0o700, dir_fd=dir_fd)
            raise FileExistsError

        with mock.patch.object(eval_diff.os, "mkdir", side_effect=racing_mkdir):
            eval_diff.write_text_private(target, '{"ok":true}\n')
        self.assertEqual(target.read_text(encoding="utf-8"), '{"ok":true}\n')
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

        # If the concurrent dir is group/world writable, check_ancestor_dir still refuses
        unsafe_target = self.work / "raced_unsafe" / "out.json"

        def unsafe_racing_mkdir(part, mode=0o777, *, dir_fd=None):
            real_mkdir(part, 0o777, dir_fd=dir_fd)
            os.chmod(self.work / "raced_unsafe", 0o777)
            raise FileExistsError

        with (
            mock.patch.object(eval_diff.os, "mkdir", side_effect=unsafe_racing_mkdir),
            self.assertRaises(eval_diff.EvalDiffError),
        ):
            eval_diff.write_text_private(unsafe_target, '{"ok":true}\n')

    def test_fchmod_failure_closes_fd_and_raises_eval_diff_error(self):
        # R2-03: fchmod failure after mkdir closes nxt fd and maps OSError -> EvalDiffError
        from unittest import mock

        closed_fds: list[int] = []
        real_close = os.close

        def track_close(fd):
            closed_fds.append(fd)
            return real_close(fd)

        target = self.work / "fchmod_fail_dir" / "out.json"
        with (
            mock.patch.object(
                eval_diff.os, "fchmod", side_effect=OSError("fchmod blocked")
            ),
            mock.patch.object(eval_diff.os, "close", side_effect=track_close),
            self.assertRaises(eval_diff.EvalDiffError) as caught,
        ):
            eval_diff.write_text_private(target, '{"ok":true}\n')
        self.assertEqual(caught.exception.code, 5)
        self.assertGreaterEqual(len(closed_fds), 2)


if __name__ == "__main__":
    unittest.main()
