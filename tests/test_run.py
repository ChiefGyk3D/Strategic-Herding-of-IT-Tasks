import base64
import contextlib
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import _bootstrap
from _helpers import BRIEF
from test_routing import ROUTING_CONFIG

from shit import adapters, brief, cli, project, run, store, store_tasks
from shit.errors import ContractError, ShitError


class RunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        self.repo.chmod(0o755)
        _bootstrap.make_git_dir(self.repo / ".git")
        self.proj = project.Project.init(self.repo)
        self.addCleanup(self.proj.close)
        store.init_store(self.proj)
        store_tasks.create_task(
            self.proj,
            task_id="t1",
            title="TITLE_SENTINEL",
            summary="SUMMARY_SENTINEL",
            owner="human",
            actor="human",
        )
        (self.repo / ".shit" / "briefs").mkdir()
        (self.repo / ".shit" / "briefs").chmod(0o755)
        self.proj.create_exclusive("briefs/t1.md", BRIEF.encode())

    def test_json_export_matches_original_serialization(self):
        code, exported, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(
            exported, json.dumps(json.loads(exported), ensure_ascii=False) + "\n"
        )

    def test_override_recorded_before_export_and_failure_blocks(self):
        with patch("shit.run.record_override", side_effect=ShitError(3)):
            code, out, err = self._cli(
                "--adapter", "codex", "--override=--skip-git-repo-check"
            )
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertTrue(err)
        with patch("shit.run.record_override") as record:
            code, out, _ = self._cli(
                "--adapter", "codex", "--override=--skip-git-repo-check"
            )
        self.assertEqual(code, 0)
        record.assert_called_once()
        self.assertTrue(out)

    def test_binding_and_duplicate(self):
        result = {
            "plan_digest": "a" * 64,
            "adapter": "codex",
            "exit_status": 0,
            "signal": None,
            "timed_out": False,
            "group_signaled": False,
            "streams_abandoned": False,
            "duration_seconds": 1,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        store_tasks.create_task(
            self.proj,
            task_id="t2",
            title="T",
            summary="S",
            owner="human",
            actor="human",
        )
        code, exported, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual(code, 0)
        path = self.repo / "result.json"

        def invoke(task):
            path.write_text(json.dumps(result))
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                return cli.main(["run", "record", "result.json", "--task", task])

        self.assertNotEqual(invoke("t1"), 0)
        result["plan_digest"] = hashlib.sha256(exported.encode()).hexdigest()
        result["duration_seconds"] = 2
        self.assertNotEqual(invoke("t2"), 0)
        result["duration_seconds"] = 1
        self.assertEqual(invoke("t1"), 0)
        self.assertNotEqual(invoke("t1"), 0)

    def test_result_id_contains_full_sha256(self):
        expected = (
            base64.b32encode(hashlib.sha256(("a" * 64).encode()).digest())
            .decode()
            .lower()
            .rstrip("=")
        )
        self.assertEqual(run.evidence_id("result", "a" * 64), "run-result-" + expected)

    def test_result_file_recorded_once_across_tasks(self):
        store_tasks.create_task(
            self.proj,
            task_id="t2",
            title="T",
            summary="S",
            owner="human",
            actor="human",
        )
        code, exported, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual(code, 0)
        digest = hashlib.sha256(exported.encode()).hexdigest()
        self.proj.create_exclusive("briefs/t2.md", BRIEF.encode())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["run", "t2", "--adapter", "codex", "--json"])
        self.assertEqual((code, out.getvalue()), (0, exported))
        result = {
            "plan_digest": digest,
            "adapter": "codex",
            "exit_status": 0,
            "signal": None,
            "timed_out": False,
            "group_signaled": False,
            "streams_abandoned": False,
            "duration_seconds": 1,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        path = self.repo / "result.json"
        path.write_text(json.dumps(result))

        def invoke(task):
            err = io.StringIO()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(err),
            ):
                code = cli.main(["run", "record", "result.json", "--task", task])
            return code, err.getvalue()

        self.assertEqual(invoke("t1")[0], 0)
        path.write_text(json.dumps(result, indent=2))
        self.assertEqual(
            invoke("t2"),
            (
                3,
                "run record: this result was already recorded\nshit: record rejected (exit 3)\n",
            ),
        )
        result["duration_seconds"] = 2
        path.write_text(json.dumps(result))
        self.assertEqual(invoke("t2")[0], 0)

    def test_refused_task_does_not_block_matching_task(self):
        store_tasks.create_task(
            self.proj,
            task_id="t2",
            title="T",
            summary="S",
            owner="human",
            actor="human",
        )
        self.proj.create_exclusive("briefs/t2.md", BRIEF.encode())
        code, exported, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual(code, 0)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["run", "t2", "--adapter", "codex", "--json"]), 0)
        self.assertEqual(out.getvalue(), exported)
        result = {
            "plan_digest": hashlib.sha256(exported.encode()).hexdigest(),
            "adapter": "codex",
            "exit_status": 0,
            "signal": None,
            "timed_out": False,
            "group_signaled": False,
            "streams_abandoned": False,
            "duration_seconds": 1,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        (self.repo / "result.json").write_text(json.dumps(result))
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(
                cli.main(["run", "record", "result.json", "--task", "t1"]), 0
            )
            before = set(self.repo.glob("run-evidence-*"))
            result["duration_seconds"] = 2
            (self.repo / "result.json").write_text(json.dumps(result))
            self.assertNotEqual(
                cli.main(["run", "record", "result.json", "--task", "t1"]), 0
            )
            self.assertEqual(set(self.repo.glob("run-evidence-*")), before)
            self.assertEqual(
                cli.main(["run", "record", "result.json", "--task", "t2"]), 0
            )

    def test_evidence_id_includes_nonce(self):
        self.assertNotEqual(
            run.evidence_id("export", "t1", "a" * 64, "1" * 32),
            run.evidence_id("export", "t1", "a" * 64, "2" * 32),
        )

    def test_export_record_task_check(self):
        digest = "a" * 64
        nonce = "b" * 32
        run.add_run_evidence(
            self.proj,
            "t1",
            run.evidence_id("export", "t1", digest, nonce),
            {
                "plan_digest": digest,
                "task_id": "t2",
                "adapter": "codex",
                "nonce": nonce,
            },
            "Run plan export",
        )
        with self.assertRaises(run.ExportMismatch):
            run.require_export(self.proj, "t1", digest, "codex")

    def test_two_exports_allow_two_results(self):
        code, exported, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual(code, 0)
        code, second, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual((code, second), (0, exported))
        result = {
            "plan_digest": hashlib.sha256(exported.encode()).hexdigest(),
            "adapter": "codex",
            "exit_status": 0,
            "signal": None,
            "timed_out": False,
            "group_signaled": False,
            "streams_abandoned": False,
            "duration_seconds": 1,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        (self.repo / "result.json").write_text(json.dumps(result))

        def invoke():
            err = io.StringIO()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(err),
            ):
                code = cli.main(["run", "record", "result.json", "--task", "t1"])
            return code, err.getvalue()

        self.assertEqual(invoke()[0], 0)
        code, err = invoke()
        self.assertEqual(code, 3)
        self.assertIn("this result was already recorded", err)
        result["duration_seconds"] = 2
        (self.repo / "result.json").write_text(json.dumps(result))
        self.assertEqual(invoke()[0], 0)
        result["duration_seconds"] = 3
        (self.repo / "result.json").write_text(json.dumps(result))
        code, err = invoke()
        self.assertEqual(code, 3)
        self.assertIn("no unused export", err)

    def test_concurrent_export_consumption_is_atomic(self):
        old = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, old)
        for iteration in range(20):
            digest = hashlib.sha256(str(iteration).encode()).hexdigest()
            run.record_export(self.proj, "t1", digest, "codex")
            barrier = threading.Barrier(2)
            outcomes = []
            error = io.StringIO()
            for n in range(2):
                result = {
                    "plan_digest": digest,
                    "adapter": "codex",
                    "exit_status": 0,
                    "signal": None,
                    "timed_out": False,
                    "group_signaled": False,
                    "streams_abandoned": False,
                    "duration_seconds": n + 1,
                    "stdout_bytes": 0,
                    "stderr_bytes": 0,
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
                (self.repo / f"result-{n}.json").write_text(json.dumps(result))

            def invoke(number, barrier=barrier, outcomes=outcomes):
                barrier.wait(timeout=10)
                outcomes.append(
                    run.record_result(
                        SimpleNamespace(result_file=f"result-{number}.json", task="t1")
                    )[0]
                )

            threads = [threading.Thread(target=invoke, args=(n,)) for n in range(2)]
            with contextlib.redirect_stderr(error):
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(30)
                    self.assertFalse(thread.is_alive())
            self.assertCountEqual(outcomes, [0, 3])
            self.assertEqual(error.getvalue(), "run record: no unused export\n")
            records = store_tasks.list_task_evidence(self.proj, "t1", "run-result-")
            matches = [
                r
                for r in records
                if json.loads(self.proj.root_read(r["path"], run.RESULT_CAP))["result"][
                    "plan_digest"
                ]
                == digest
            ]
            self.assertEqual(len(matches), 1)

    def test_count_check_runs_in_write_transaction(self):
        digest = "a" * 64
        run.record_export(self.proj, "t1", digest, "codex")
        seen = []

        def check(conn, task, rec):
            seen.append(conn.in_transaction)
            run.require_export(self.proj, "t1", digest, "codex", conn, "b" * 64)

        run.add_run_evidence(
            self.proj,
            "t1",
            "run-result-test",
            {"result": {"plan_digest": digest, "adapter": "codex"}, "sha256": "b" * 64},
            "result",
            check=check,
        )
        self.assertEqual(seen, [True])

    def test_duplicate_hash_rejected_with_different_record_id(self):
        digest, result_hash = "a" * 64, "b" * 64
        run.record_export(self.proj, "t1", digest, "codex")
        run.record_export(self.proj, "t1", digest, "codex")
        evidence = {
            "result": {"plan_digest": digest, "adapter": "codex"},
            "sha256": result_hash,
        }

        def check(conn, task, rec):
            run.require_export(self.proj, "t1", digest, "codex", conn, result_hash)

        run.add_run_evidence(
            self.proj, "t1", "run-result-first", evidence, "result", check=check
        )
        with self.assertRaises(store_tasks.DuplicateRecord):
            run.add_run_evidence(
                self.proj, "t1", "run-result-second", evidence, "result", check=check
            )

    def test_filtered_record_listing_bounds_rows_returned(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.execute(
            "CREATE TABLE records (kind TEXT, record_id TEXT, task_id TEXT, sha256 TEXT, size INTEGER)"
        )
        conn.executemany(
            "INSERT INTO records VALUES (?, ?, ?, ?, ?)",
            [("evidence", f"run-result-{n:05}", "other", "a", 1) for n in range(3000)]
            + [("evidence", "run-result-target", "t1", "b", 1)],
        )

        class CountingConnection:
            def __init__(self):
                self.examined = 0

            def execute(self, sql, parameters):
                rows = conn.execute(sql, parameters).fetchall()
                self.examined += len(rows)
                return rows

        counted = CountingConnection()
        rows = store.list_task_records(counted, "evidence", "t1", "run-result-", 10001)
        self.assertEqual([r["record_id"] for r in rows], ["run-result-target"])
        self.assertEqual(counted.examined, 1)

    def test_scan_cap_refuses(self):
        run.record_export(self.proj, "t1", "a" * 64, "codex")
        with (
            patch.object(store_tasks, "EVIDENCE_SCAN_CAP", 0),
            self.assertRaisesRegex(ShitError, "evidence scan limit exceeded"),
        ):
            run.require_export(self.proj, "t1", "a" * 64, "codex")

    def test_reserved_evidence_prefixes(self):
        (self.repo / "proof").write_text("proof")
        self._cli("--adapter", "codex", "--json")
        for prefix in ("run-export-", "run-result-"):
            err = io.StringIO()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(err),
            ):
                code = cli.main(
                    [
                        "evidence",
                        "add",
                        "t1",
                        prefix + "fake",
                        "--path",
                        "proof",
                        "--description",
                        "d",
                        "--actor",
                        "human",
                    ]
                )
            self.assertNotEqual(code, 0)
            self.assertIn("reserved", err.getvalue())

    def test_forged_export_id_ignored(self):
        digest, nonce = "a" * 64, "b" * 32
        run.add_run_evidence(
            self.proj,
            "t1",
            "run-export-forged",
            {
                "plan_digest": digest,
                "task_id": "t1",
                "adapter": "codex",
                "nonce": nonce,
            },
            "export",
        )
        with self.assertRaises(run.ExportMismatch):
            run.require_export(self.proj, "t1", digest, "codex")

    def test_malformed_export_skipped(self):
        digest = "a" * 64
        name = run.write_evidence_file(self.proj, b"not json sentinel")
        store_tasks.add_run_evidence(
            self.proj,
            task_id="t1",
            evidence_id="run-export-bad",
            path=name,
            description="bad",
            actor="human",
        )
        run.record_export(self.proj, "t1", digest, "codex")
        run.require_export(self.proj, "t1", digest, "codex")

    def test_export_adapter_binding(self):
        code, exported, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual(code, 0)
        digest = hashlib.sha256(exported.encode()).hexdigest()
        evidence = json.loads(next(self.repo.glob("run-evidence-*.json")).read_text())
        self.assertEqual(evidence["task_id"], "t1")
        self.assertEqual(evidence["plan_digest"], digest)
        self.assertEqual(evidence["adapter"], "codex")
        self.assertRegex(evidence["nonce"], r"^[0-9a-f]{32}$")
        result = {
            "plan_digest": digest,
            "adapter": "claude",
            "exit_status": 0,
            "signal": None,
            "timed_out": False,
            "group_signaled": False,
            "streams_abandoned": False,
            "duration_seconds": 1,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        (self.repo / "result.json").write_text(json.dumps(result))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["run", "record", "result.json", "--task", "t1"])
        self.assertNotEqual(code, 0)
        self.assertIn("adapter", err.getvalue().lower())
        self.assertNotIn(json.dumps(result), out.getvalue() + err.getvalue())
        result["adapter"] = "codex"
        (self.repo / "result.json").write_text(json.dumps(result))
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(
                cli.main(["run", "record", "result.json", "--task", "t1"]), 0
            )

    def test_generated_evidence_name_is_gitignored(self):
        name = run.write_evidence_file(self.proj, b"data")
        ignore = Path(__file__).resolve().parents[1] / ".gitignore"
        (self.repo / ".gitignore").write_text(ignore.read_text())
        subprocess.run(
            ["git", "init", "-q", str(self.repo)], check=True, capture_output=True
        )
        result = subprocess.run(
            ["git", "check-ignore", name],
            cwd=self.repo,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), name)

    def test_export_record_failure_blocks_output(self):
        with patch("shit.run.record_export", side_effect=ShitError(3)):
            code, out, err = self._cli("--adapter", "codex", "--json")
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertTrue(err)

    def test_post_commit_failure_preserves_export_evidence(self):
        def fault(stage):
            if stage == "committed":
                raise RuntimeError("post commit")

        with (
            patch("shit.store_tasks._fault", side_effect=fault),
            self.assertRaisesRegex(RuntimeError, "post commit"),
        ):
            run.record_export(self.proj, "t1", "a" * 64, "codex")
        files = list(self.repo.glob("run-evidence-*.json"))
        self.assertEqual(len(files), 1)
        run.require_export(self.proj, "t1", "a" * 64, "codex")

    def test_pre_commit_check_refusal_removes_evidence(self):
        def refuse(conn, task, record):
            raise ShitError(3)

        with self.assertRaises(ShitError):
            run.add_run_evidence(
                self.proj, "t1", "run-export-test", {}, "export", check=refuse
            )
        self.assertEqual(list(self.repo.glob("run-evidence-*")), [])

    def test_failed_commit_lookup_preserves_file_and_original_error(self):
        with (
            patch(
                "shit.store_tasks.add_run_evidence",
                side_effect=RuntimeError("original"),
            ),
            patch(
                "shit.store_tasks.get_record_index", side_effect=RuntimeError("lookup")
            ),
            self.assertRaisesRegex(RuntimeError, "original"),
        ):
            run.record_export(self.proj, "t1", "a" * 64, "codex")
        self.assertEqual(len(list(self.repo.glob("run-evidence-*"))), 1)

    def test_missing_export_file_rejects_result(self):
        code, exported, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual(code, 0)
        next(self.repo.glob("run-evidence-*.json")).unlink()
        result = {
            "plan_digest": hashlib.sha256(exported.encode()).hexdigest(),
            "adapter": "codex",
            "exit_status": 0,
            "signal": None,
            "timed_out": False,
            "group_signaled": False,
            "streams_abandoned": False,
            "duration_seconds": 1,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        (self.repo / "result.json").write_text(json.dumps(result))
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = cli.main(["run", "record", "result.json", "--task", "t1"])
        self.assertEqual(code, run.REJECTED)
        self.assertIn("no unused export", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_insert_failure_removes_published_file(self):
        for call in (
            lambda: run.record_override(self.proj, "t1", ["x"]),
            lambda: run.record_export(self.proj, "t1", "a" * 64, "codex"),
        ):
            with (
                patch("shit.store_tasks.add_run_evidence", side_effect=ShitError(3)),
                self.assertRaises(ShitError),
            ):
                call()
            self.assertEqual(list(self.repo.glob("run-evidence-*")), [])

    def test_result_insert_failure_removes_published_file(self):
        code, exported, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual(code, 0)
        digest = hashlib.sha256(exported.encode()).hexdigest()
        result = {
            "plan_digest": digest,
            "adapter": "codex",
            "exit_status": 0,
            "signal": None,
            "timed_out": False,
            "group_signaled": False,
            "streams_abandoned": False,
            "duration_seconds": 1,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        (self.repo / "result.json").write_text(json.dumps(result))
        before = set(self.repo.glob("run-evidence-*"))
        with (
            patch("shit.store_tasks.add_run_evidence", side_effect=ShitError(3)),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = cli.main(["run", "record", "result.json", "--task", "t1"])
        self.assertNotEqual(code, 0)
        self.assertEqual(set(self.repo.glob("run-evidence-*")), before)

    def test_directory_sync_and_failure(self):
        real = os.fsync
        calls = []

        def sync(fd):
            calls.append(os.fstat(fd).st_mode)
            return real(fd)

        with patch("shit.run.os.fsync", side_effect=sync):
            name = run.write_evidence_file(self.proj, b"data")
        import stat

        self.assertTrue(stat.S_ISDIR(calls[-1]))
        (self.repo / name).unlink()
        with (
            patch("shit.run.os.fsync", side_effect=[None, OSError("failure")]),
            self.assertRaises(OSError),
        ):
            run.write_evidence_file(self.proj, b"data")
        self.assertEqual(list(self.repo.glob("run-evidence-*")), [])

    def test_result_validation(self):
        result = {
            "plan_digest": "a" * 64,
            "adapter": "codex",
            "exit_status": 0,
            "signal": None,
            "timed_out": False,
            "group_signaled": False,
            "streams_abandoned": False,
            "duration_seconds": 1.2,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        raw = json.dumps(result).encode()
        self.assertEqual(run.validate_result(raw), result)
        for change in (
            {"environment": ["SECRET=value"]},
            {"exit_status": True},
            {"duration_seconds": "1"},
            {"duration_seconds": 10**400},
            {"duration_seconds": True},
            {"duration_seconds": -1},
            {"stdout_bytes": 1.5},
            {"stderr_bytes": True},
            {"stderr_bytes": -1},
            {"signal": 1.5, "exit_status": None},
            {"plan_digest": "x" * 64},
        ):
            with self.subTest(change=change), self.assertRaises(ShitError):
                run.validate_result(json.dumps({**result, **change}).encode())
        with self.assertRaises(ShitError):
            run.validate_result(raw + b" " * run.RESULT_CAP)

    def test_record_launcher_result_as_evidence(self):
        result = {
            "plan_digest": "a" * 64,
            "adapter": "codex",
            "exit_status": 0,
            "signal": None,
            "timed_out": False,
            "group_signaled": False,
            "streams_abandoned": False,
            "duration_seconds": 0.1,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        code, exported, _ = self._cli("--adapter", "codex", "--json")
        self.assertEqual(code, 0)
        result["plan_digest"] = hashlib.sha256(exported.encode()).hexdigest()
        (self.repo / "result.json").write_text(json.dumps(result))
        old = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, old)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["run", "record", "result.json", "--task", "t1"])
        self.assertEqual(code, 0, err.getvalue())
        copies = list(self.repo.glob("run-evidence-*.json"))
        self.assertEqual(len(copies), 2)
        evidence = next(
            json.loads(p.read_text())
            for p in copies
            if "result" in json.loads(p.read_text())
        )
        raw = (self.repo / "result.json").read_bytes()
        self.assertEqual(evidence["result"], result)
        self.assertEqual(evidence["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(evidence["size"], len(raw))
        self.assertEqual(evidence["task_id"], "t1")
        self.assertNotIn("environment", json.dumps(evidence))

    def test_evidence_failure_removes_temporary_file(self):
        with (
            patch("os.fsync", side_effect=OSError("failure")),
            self.assertRaises(OSError),
        ):
            run.write_evidence_file(self.proj, b"data")
        self.assertEqual(list(self.repo.glob("run-evidence-*")), [])
        old = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, old)
        (self.repo / "result.json").write_text("{}")
        with (
            patch(
                "shit.run.validate_result",
                return_value={"plan_digest": "a" * 64, "adapter": "codex"},
            ),
            patch("shit.run.require_export", return_value=["a" * 32]),
            patch("os.fsync", side_effect=OSError("failure")),
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            code = cli.main(["run", "record", "result.json", "--task", "t1"])
        self.assertNotEqual(code, 0)
        self.assertTrue(err.getvalue())
        self.assertEqual(list(self.repo.glob("run-evidence-*")), [])

    def test_result_read_rejects_unsafe_files_and_growth(self):
        path = self.repo / "input.json"
        path.write_bytes(b"x" * (run.RESULT_CAP + 1))
        with self.assertRaises(ShitError):
            run.validate_result(run.read_bounded(path, run.RESULT_CAP, self.repo))
        path.unlink()
        target = self.repo / "target.json"
        target.write_bytes(b"{}")
        path.symlink_to(target)
        with self.assertRaises(ContractError):
            run.read_bounded(path, run.RESULT_CAP, self.repo)
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(ContractError):
            run.read_bounded(path, run.RESULT_CAP, self.repo)
        path.unlink()
        path.write_bytes(b"{}")
        real_read = os.fdopen

        class Growing:
            def __enter__(self):
                with path.open("ab") as stream:
                    stream.write(b"x" * run.RESULT_CAP)
                self.stream = real_read(fd, "rb")
                return self.stream

            def __exit__(self, *args):
                self.stream.close()

        def growing(fd_arg, mode):
            nonlocal fd
            fd = fd_arg
            return Growing()

        fd = None
        with patch("shit._text.os.fdopen", side_effect=growing):
            raw = run.read_bounded(path, run.RESULT_CAP, self.repo)
        self.assertEqual(len(raw), run.RESULT_CAP + 1)
        with self.assertRaises(ShitError):
            run.validate_result(raw)

    def test_validated_brief_and_refusals(self):
        plan = run.resolve_plan(self.proj, "t1", "codex", ["--skip-git-repo-check"])
        self.assertIn("Do the thing.", plan.stdin)
        self.assertNotIn("TITLE_SENTINEL", plan.stdin)
        self.assertIn("--skip-git-repo-check", plan.argv)
        with self.assertRaises(ContractError):
            run.resolve_plan(self.proj, "t1", "codex", ["--full-auto"])
        with self.assertRaises(ContractError):
            run.resolve_plan(self.proj, "t1", "unknown", [])
        with self.assertRaises(ShitError):
            run.resolve_plan(self.proj, "missing", "codex", [])
        path = self.repo / ".shit" / "briefs" / "t1.md"
        path.write_text("invalid")
        with self.assertRaises(ContractError):
            run.resolve_plan(self.proj, "t1", "codex", [])
        path.write_bytes(b"x" * (brief.MAX_BYTES + 1))
        with self.assertRaises(ShitError):
            run.resolve_plan(self.proj, "t1", "codex", [])
        path.rename(path.with_suffix(".missing"))
        with self.assertRaises(ShitError):
            run.resolve_plan(self.proj, "t1", "codex", [])

    def test_export_exactness_and_secret(self):
        original = adapters.get("codex")
        nasty = "space ; $(touch nope) 'quoted'"

        class Tiny(type(original)):
            def command(self, fields, prompt, extra):
                return ("tool", nasty, *extra), prompt

        old = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, old)

        def invoke(*args):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["run", "t1", "--adapter", "codex", *args])
            return code, out.getvalue(), err.getvalue()

        with (
            patch("shit.run.adapters.get", return_value=Tiny()),
            patch.dict(os.environ, {"SECRET_TEST": "secret-value"}),
        ):
            code, encoded, _ = invoke("--json", "--override=--skip-git-repo-check")
            alias_code, alias, _ = invoke(
                "--dry-run", "--json", "--override=--skip-git-repo-check"
            )
            plain_code, plain, _ = invoke(
                "--show-brief", "--override=--skip-git-repo-check"
            )
        self.assertEqual((code, alias_code, plain_code), (0, 0, 0))
        self.assertEqual(json.loads(encoded), json.loads(alias))
        data = json.loads(encoded)
        self.assertEqual(data["argv"], ["tool", nasty, "--skip-git-repo-check"])
        self.assertEqual(
            [json.loads(line) for line in plain.splitlines()[1:4]], data["argv"]
        )
        self.assertEqual(data["cwd"], str(self.repo))
        self.assertTrue(data["stdin"])
        plan = run.resolve_plan(self.proj, "t1", "codex", [])
        self.assertEqual(data["stdin_bytes"], len(plan.stdin.encode()))
        self.assertIn("Do the thing.", plan.stdin)
        self.assertNotIn("Do the thing.", str(data["argv"]))
        self.assertEqual(data["timeout"], 600)
        self.assertEqual(data["overrides"], ["--skip-git-repo-check"])
        self.assertIn("PATH", data["environment"])
        self.assertNotIn("SECRET_TEST", encoded)
        self.assertNotIn("secret-value", encoded + plain)

    def test_json_plan_fields_for_each_adapter_and_text_stability(self):
        hostile = "title ; $(touch nope) 'quoted' Ω"
        for name in ("antigravity", "codex", "claude", "copilot", "prompt"):
            with self.subTest(adapter=name):
                plan = adapters.get(name).prepare(
                    BRIEF.replace("Do the thing.", hostile)
                )
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    run.show_plan(plan, self.repo, True)
                data = json.loads(out.getvalue())
                self.assertEqual(data["format"], 1)
                self.assertEqual(data["adapter"], name)
                self.assertEqual(data["stdin_text"], plan.stdin or None)
                self.assertEqual(
                    data["environment"],
                    list(dict.fromkeys((*run.BASE_ENV, *plan.env_allow))),
                )
                if plan.stdin:
                    self.assertIn(hostile, data["stdin_text"])
                if name in ("antigravity", "copilot"):
                    self.assertEqual(sum(hostile in arg for arg in data["argv"]), 1)
                if plan.argv is None:
                    self.assertEqual(data["prompt"], plan.prompt)
                else:
                    self.assertNotIn("prompt", data)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    run.show_plan(plan, self.repo, False)
                args = [arg for arg in plan.argv or ()]
                expected = "argv:\n" + "".join(
                    json.dumps(arg, ensure_ascii=False) + "\n" for arg in args
                )
                expected += (
                    "environment names: " + ", ".join(data["environment"]) + "\n"
                )
                expected += (
                    "working directory: "
                    + json.dumps(str(self.repo), ensure_ascii=False)
                    + "\n"
                )
                expected += f"stdin: {'yes' if plan.stdin else 'no'} ({len(plan.stdin.encode())} bytes)\n"
                expected += f"recommended timeout: {plan.timeout} seconds\n"
                self.assertEqual(out.getvalue(), expected)

    def test_routing_settings_and_class(self):
        (self.repo / "config.toml").write_text(ROUTING_CONFIG)
        settings = run.config.read_in(self.proj)
        with self.assertRaises(ContractError) as expected:
            adapters.get("codex").prepare(BRIEF, settings=settings)
        with self.assertRaises(ContractError) as actual:
            run.resolve_plan(self.proj, "t1", "codex", [])
        self.assertEqual(str(actual.exception), str(expected.exception))
        plan = run.resolve_plan(
            self.proj, "t1", "codex", [], "implementer-well-specified"
        )
        self.assertIn("Do the thing.", plan.stdin)

    def test_copilot_brief_exact_export(self):
        plan = run.resolve_plan(self.proj, "t1", "copilot", [])

        def output(as_json=False, show_brief=False):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                run.show_plan(plan, self.repo, as_json, show_brief)
            return out.getvalue()

        default = output()
        self.assertIn("Do the thing.", default)
        self.assertEqual(json.loads(default.splitlines()[3]), plan.prompt)
        self.assertIn("Do the thing.", output(show_brief=True))
        self.assertEqual(json.loads(output(as_json=True))["argv"], list(plan.argv))
        self.assertEqual(plan.stdin, "")

    def test_configured_timeout_bounds(self):
        from shit import config

        for value in (1, 86400):
            with patch(
                "shit.run.config.read_in",
                return_value={
                    "run": {"timeout": value},
                    "store": {"backend": "sqlite", "busy_timeout_ms": 60000},
                },
            ):
                self.assertEqual(
                    run.resolve_plan(self.proj, "t1", "codex", []).timeout, value
                )
        for value in (0, 86401, True):
            with self.assertRaises(ContractError):
                config._check_value("run_timeout", value)

    # Audit of the exported plan for issue #231: safe default, logged override, one argument, names only.
    def _cli(self, *args):
        old = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, old)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["run", "t1", *args])
        return code, out.getvalue(), err.getvalue()

    def test_default_plan_is_safe_for_every_adapter(self):
        for name in ("antigravity", "codex", "claude", "copilot", "prompt"):
            with self.subTest(adapter=name):
                plan = run.resolve_plan(self.proj, "t1", name, [])
                self.assertEqual(plan.overrides, ())
                self.assertEqual(run.plan_data(plan, self.repo)["overrides"], [])
                for arg in plan.argv or ():
                    self.assertNotIn(
                        arg,
                        (
                            "--full-auto",
                            "--yolo",
                            "--allow-all-tools",
                            "--dangerously-skip-permissions",
                        ),
                    )
        self.assertEqual(
            run.resolve_plan(self.proj, "t1", "codex", []).argv,
            ("codex", "exec", "--sandbox", "read-only", "-"),
        )

    def test_override_is_listed_in_text_and_json_and_unsafe_one_refused(self):
        code, text, _ = self._cli(
            "--adapter", "codex", "--override=--skip-git-repo-check"
        )
        self.assertEqual(code, 0)
        self.assertIn('override: "--skip-git-repo-check"', text)
        code, out, err = self._cli("--adapter", "codex", "--override=--full-auto")
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertNotIn("--full-auto", out + err)

    def test_hostile_task_text_is_one_argument_and_environment_is_names_only(self):
        hostile = "x'; $(touch nope) --full-auto\n-p"
        path = self.repo / ".shit" / "briefs" / "t1.md"
        path.write_text(BRIEF.replace("Do the thing.", hostile.replace("\n", " ")))
        with patch.dict(os.environ, {"PATH": "/p-sentinel", "HOME": "/h-sentinel"}):
            plan = run.resolve_plan(self.proj, "t1", "copilot", [])
            code, out, _ = self._cli("--adapter", "copilot", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(plan.argv[:2], ("copilot", "-p"))
        self.assertEqual(len(plan.argv), 3)
        self.assertIn("--full-auto", plan.argv[2])
        data = json.loads(out)
        self.assertEqual(len(data["argv"]), 3)
        self.assertEqual(sum("touch nope" in a for a in data["argv"]), 1)
        self.assertNotIn("sentinel", out)
        self.assertEqual(
            data["environment"], ["PATH", "LANG", "LC_ALL", "TERM", "HOME", "TZ"]
        )
