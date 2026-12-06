import contextlib
import ctypes
import io
import json
import os
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import _bootstrap
from _helpers import BRIEF

from shit import adapters, brief, cli, project, run, store, store_tasks
from shit.errors import ContractError, ShitError


class RunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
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
        self.proj.create_exclusive("briefs/t1.md", BRIEF.encode())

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

    def test_cli_dry_run_and_real_run(self):
        original = adapters.get("codex")

        class Tiny(type(original)):
            def command(self, fields, prompt, extra):
                return (sys.executable, "-c", "import os; print(os.getcwd())"), prompt

        def invoke(*args):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["run", "t1", "--adapter", "codex", *args])
            return code, out.getvalue(), err.getvalue()

        old = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, old)
        with (
            patch("shit.run.adapters.get", return_value=Tiny()),
            patch(
                "shit.run.SubprocessLauncher.launch",
                side_effect=AssertionError("launched"),
            ),
        ):
            code, plain, _ = invoke("--dry-run")
            code_json, encoded, _ = invoke("--dry-run", "--json")
        self.assertEqual((code, code_json), (0, 0))
        argv = [
            json.loads(line) for line in plain.splitlines()[1:] if line.startswith('"')
        ]
        self.assertEqual(argv, json.loads(encoded)["argv"])
        launch = run.SubprocessLauncher.launch
        launched = []
        child_cwds = []

        def capture(self, argv, *args):
            launched.append(argv)
            result = launch(self, argv, *args)
            child_cwds.append(result.stdout.decode().strip())
            return result

        with (
            patch("shit.run.adapters.get", return_value=Tiny()),
            patch.object(run.SubprocessLauncher, "launch", capture),
        ):
            code, output, _ = invoke("--json")
        self.assertEqual(launched, [argv])
        self.assertTrue(os.path.samefile(child_cwds[0], self.repo))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["exit_code"], 0)

        repo = self.repo
        fake_cwds = []

        def fake_launch(self, argv, env, stdin, cwd, timeout, max_output):
            fake_cwds.append(cwd)
            if not os.path.samefile(cwd, repo):
                raise AssertionError("wrong cwd")
            return run.Result(0, False, 0, False, b"", b"")

        with (
            patch("shit.run.adapters.get", return_value=Tiny()),
            patch.object(run.SubprocessLauncher, "launch", fake_launch),
        ):
            code, _, _ = invoke()
        self.assertEqual(code, 0)
        self.assertRegex(fake_cwds[0], r"^/proc/self/fd/\d+$")

        with (
            patch("shit.run.adapters.get", return_value=Tiny()),
            patch("shit.run.os.path.isdir", return_value=False),
        ):
            code, _, err = invoke()
        self.assertEqual(code, 11)
        self.assertIn("subprocess or tool unavailable", err)

        class Failing(Tiny):
            def command(self, fields, prompt, extra):
                return (sys.executable, "-c", "raise SystemExit(7)"), prompt

        with patch("shit.run.adapters.get", return_value=Failing()):
            code, output, _ = invoke("--json")
        self.assertEqual(code, 7)
        self.assertEqual(json.loads(output)["exit_code"], 7)
        self.assertFalse((self.repo / ".shit" / "evidence").exists())
        self.assertFalse((self.repo / ".shit" / "reports").exists())

    def test_timeout_kills_descendant(self):
        # Adopt orphaned grandchildren so their disappearance can be observed even in containers.
        libc = ctypes.CDLL(None, use_errno=True)
        self.assertEqual(libc.prctl(36, 1, 0, 0, 0), 0)
        pidfile = Path(self.temp.name) / "pid"
        child = "import subprocess,sys,time; p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); open(sys.argv[1],'w').write(str(p.pid)); time.sleep(30)"
        pid = None
        try:
            result = run.SubprocessLauncher().launch(
                [sys.executable, "-c", child, str(pidfile)],
                run.minimal_env(os.environ, ()),
                None,
                str(self.repo),
                2,
                1024,
            )
            self.assertTrue(result.timed_out)
            pid = int(pidfile.read_text())
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    waited, _ = os.waitpid(pid, os.WNOHANG)
                    if waited:
                        break
                except ChildProcessError:
                    pass
                time.sleep(0.05)
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
        finally:
            if pid is None and pidfile.exists():
                pid = int(pidfile.read_text())
            if pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                except (ProcessLookupError, ChildProcessError):
                    pass
            libc.prctl(36, 0, 0, 0)

    def test_filter_and_cap(self):
        launcher = run.SubprocessLauncher()
        env = run.minimal_env(
            {"PATH": os.environ.get("PATH", ""), "SECRET_TEST": "hidden"}, ()
        )
        result = launcher.launch(
            [sys.executable, "-c", "import os; print(sorted(os.environ))"],
            env,
            None,
            ".",
            5,
            1024,
        )
        self.assertNotIn(b"SECRET_TEST", result.stdout)
        result = launcher.launch(
            [sys.executable, "-c", 'print("x" * 10000)'], env, None, ".", 5, 50
        )
        self.assertTrue(result.truncated)
        self.assertLessEqual(len(result.stdout) + len(result.stderr), 50)
