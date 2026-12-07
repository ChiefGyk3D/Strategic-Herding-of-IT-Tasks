"""Integration checks for the optional external launcher."""

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "tools" / "shit-launch.py"


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT, prefix=".proof-001-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.root.chmod(0o755)
        self.plan = {
            "format": 1,
            "adapter": "example",
            "argv": [sys.executable, "-c", "pass"],
            "environment": [],
            "cwd": str(self.root),
            "stdin": False,
            "stdin_bytes": 0,
            "stdin_text": None,
            "overrides": [],
            "timeout": 2,
        }

    def run_plan(self, plan=None):
        return subprocess.run(
            [sys.executable, str(LAUNCHER), "-"],
            input=json.dumps(plan or self.plan),
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )

    def test_umask_fixture_from_repo_directory_without_pythonpath(self):
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                str(ROOT / "tests"),
                "-p",
                "test_launcher.py",
                "-k",
                "test_fixture_umask_hermeticity",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_fixture_umask_hermeticity(self):
        names = [
            "test_cwd_race_pins_open_directory",
            "test_cwd_permissions",
            "test_writable_plan_has_specific_refusal",
            "test_plan_path_components",
            "test_digest_match_mismatch_and_invalid",
            "test_digest_rejects_swap_through_held_writable_descriptor",
        ]
        script = (
            "import os,sys,unittest; os.umask(int(sys.argv[1], 8)); "
            "unittest.main(module=None, argv=[sys.argv[0], *sys.argv[2:]])"
        )
        for mask in ("002", "022", "077"):
            with self.subTest(umask=mask):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        script,
                        mask,
                        *(f"test_launcher.LauncherTests.{name}" for name in names),
                    ],
                    env={**os.environ, "PYTHONPATH": str(ROOT / "tests")},
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_override_limits(self):
        for overrides in (["x"] * 65, ["x" * 257]):
            self.assertEqual(
                self.run_plan(dict(self.plan, overrides=overrides)).returncode, 20
            )

    def test_world_writable_cwd_refused(self):
        for mode in (0o777, 0o1777):
            self.root.chmod(mode)
            result = self.run_plan()
            self.assertEqual(
                (result.returncode, result.stderr),
                (24, "cwd-invalid: directory is writable by others (chmod go-w DIR)\n"),
            )

    def load_launcher(self):
        spec = importlib.util.spec_from_file_location("launcher_cwd", LAUNCHER)
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)
        return launcher

    def test_sticky_world_writable_cwd_refused(self):
        self.root.chmod(0o1777)
        self.assertEqual(self.run_plan().returncode, 24)

    def test_nonsticky_world_writable_cwd_refused(self):
        self.root.chmod(0o777)
        self.assertEqual(self.run_plan().returncode, 24)

    def make_runner(self):
        runner = self.root / "runner"
        runner.write_text(f"#!{sys.executable}\nopen('marker', 'w').close()\n")
        runner.chmod(0o755)
        return runner

    def test_group_writable_relative_runner_refused(self):
        self.make_runner()
        self.root.chmod(0o775)
        self.plan["argv"] = ["./runner"]
        result = self.run_plan()
        self.assertEqual(
            (result.returncode, result.stderr),
            (
                24,
                "cwd-invalid: relative executable in a group-writable directory (use an absolute path or chmod g-w DIR)\n",
            ),
        )
        self.assertFalse((self.root / "marker").exists())

    def test_group_writable_absolute_runner_allowed(self):
        runner = self.make_runner()
        self.root.chmod(0o775)
        self.plan["argv"] = [str(runner)]
        self.assertEqual(self.run_plan().returncode, 0)
        self.assertTrue((self.root / "marker").exists())

    def test_group_writable_bare_runner_refused(self):
        self.make_runner()
        self.root.chmod(0o775)
        self.plan["argv"] = ["runner"]
        result = self.run_plan()
        self.assertEqual(
            (result.returncode, result.stderr),
            (
                24,
                "cwd-invalid: relative executable in a group-writable directory (use an absolute path or chmod g-w DIR)\n",
            ),
        )
        self.assertFalse((self.root / "marker").exists())

    def test_private_cwd_relative_runner_allowed(self):
        self.make_runner()
        self.root.chmod(0o755)
        self.plan["argv"] = ["./runner"]
        self.assertEqual(self.run_plan().returncode, 0)
        self.assertTrue((self.root / "marker").exists())

    def test_bare_runner_rejects_relative_path_entries(self):
        self.make_runner()
        self.plan["argv"] = ["runner"]
        self.plan["environment"] = ["PATH"]
        for value in (".", "relative", ":/bin", "/bin:", "/bin::/usr/bin"):
            with self.subTest(value=value), patch.dict(os.environ, {"PATH": value}):
                result = self.run_plan()
                self.assertEqual(
                    (result.returncode, result.stderr),
                    (
                        24,
                        "cwd-invalid: PATH is relative; use an absolute executable path\n",
                    ),
                )
                self.assertFalse((self.root / "marker").exists())

    def process_dead(self, pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        status = subprocess.run(
            ["ps", "-o", "uid=", "-o", "stat=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        fields = status.stdout.split()
        return (
            status.returncode == 0
            and len(fields) == 2
            and fields[0] == str(os.getuid())
            and fields[1].startswith("Z")
        )

    def assert_child_gone(self, pid):
        self.assertTrue(
            self.process_dead(pid), "child remains alive or state is unknown"
        )

    def test_process_state_missing_status_is_not_dead(self):
        """Exercise missing status; this does not prove actual process state."""
        with (
            patch("os.kill"),
            patch(
                "subprocess.run", return_value=SimpleNamespace(returncode=1, stdout="")
            ),
        ):
            self.assertFalse(self.process_dead(12345))

    def test_portable_group_signals_precede_reap(self):
        import signal

        launcher = self.load_launcher()
        self.plan["argv"] = [sys.executable, "-c", "pass"]
        events = []
        real_killpg = os.killpg
        real_wait = subprocess.Popen.wait

        def killpg(pid, sig):
            events.append(("signal", sig))
            return real_killpg(pid, sig)

        def wait(child, *args, **kwargs):
            events.append(("reap",))
            return real_wait(child, *args, **kwargs)

        with (
            patch.object(launcher.os, "killpg", side_effect=killpg),
            patch.object(subprocess.Popen, "wait", wait),
        ):
            launcher.run(self.plan)
        self.assertEqual(
            events, [("signal", signal.SIGTERM), ("signal", signal.SIGKILL), ("reap",)]
        )

    def test_portable_exited_child_cleans_pipe_holding_grandchild(self):
        import time

        marker = self.root / "alive"
        code = (
            f"import pathlib,time; time.sleep(2); pathlib.Path({str(marker)!r}).touch()"
        )
        self.plan["argv"] = [
            sys.executable,
            "-c",
            "import subprocess,sys; p=subprocess.Popen([sys.executable,'-c',sys.argv[1]]); print(p.pid, flush=True)",
            code,
        ]
        output = self.root / "output"
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), "-", "--save-output", str(output)],
            input=json.dumps(self.plan),
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["group_signaled"])
        pid = int(json.loads(output.read_text())["stdout"].strip())
        for _ in range(100):
            if self.process_dead(pid):
                break
            time.sleep(0.02)
        else:
            self.fail("grandchild remains running")
        time.sleep(2)
        self.assertFalse(marker.exists())

    def test_post_spawn_signals(self):
        import contextlib
        import io
        import signal

        launcher = self.load_launcher()
        self.plan["argv"] = [sys.executable, "-c", "import time; time.sleep(30)"]
        real_popen = subprocess.Popen
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            children = []
            previous = {
                s: signal.getsignal(s)
                for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
            }

            def spawn(*args, children=children, **kwargs):
                child = real_popen(*args, **kwargs)
                children.append(child)
                return child

            with (
                self.subTest(signal=sig),
                patch.object(launcher.subprocess, "Popen", side_effect=spawn),
                patch.object(
                    launcher,
                    "after_spawn",
                    side_effect=lambda sig=sig: os.kill(os.getpid(), sig),
                ),
                patch.object(launcher, "read_plan", return_value=b"{}"),
                patch.object(launcher, "validate", return_value=self.plan),
                patch.object(sys, "argv", ["launcher", "-"]),
                contextlib.redirect_stderr(io.StringIO()) as err,
            ):
                self.assertEqual(launcher.main(), 30)
                self.assertEqual(err.getvalue(), "interrupted\n")
            self.assertEqual({s: signal.getsignal(s) for s in previous}, previous)
            self.assertEqual(len(children), 1)
            self.assert_child_gone(children[0].pid)

    def test_post_spawn_setup_failure_cleans_child(self):
        import contextlib
        import io
        import signal

        launcher = self.load_launcher()
        self.plan.update(
            argv=[sys.executable, "-c", "import time; time.sleep(30)"],
            stdin_text="input",
        )
        real_popen = subprocess.Popen
        real_selector = launcher.selectors.DefaultSelector
        real_blocking = os.set_blocking
        for point in ("hook", "selector", "blocking", "register", "stdin"):
            with self.subTest(point=point):
                children = []
                previous = {
                    s: signal.getsignal(s)
                    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
                }
                before = set(os.listdir("/proc/self/fd"))

                def spawn(*args, children=children, **kwargs):
                    child = real_popen(*args, **kwargs)
                    children.append(child)
                    return child

                def selector_factory(point=point):
                    if point == "selector":
                        raise OSError("original")
                    selector = real_selector()
                    register = selector.register

                    def register_checked(fileobj, events, data=None):
                        if point == "register" or (
                            point == "stdin" and data == "stdin"
                        ):
                            raise OSError("original")
                        return register(fileobj, events, data)

                    selector.register = register_checked
                    return selector

                def blocking(fd, value, point=point):
                    if point == "blocking":
                        raise OSError("original")
                    return real_blocking(fd, value)

                try:
                    with (
                        patch.object(launcher.subprocess, "Popen", side_effect=spawn),
                        patch.object(
                            launcher,
                            "after_spawn",
                            side_effect=OSError("original")
                            if point == "hook"
                            else None,
                        ),
                        patch.object(
                            launcher.selectors,
                            "DefaultSelector",
                            side_effect=selector_factory,
                        ),
                        patch.object(launcher.os, "set_blocking", side_effect=blocking),
                        patch.object(launcher, "read_plan", return_value=b"{}"),
                        patch.object(launcher, "validate", return_value=self.plan),
                        patch.object(sys, "argv", ["launcher", "-"]),
                        contextlib.redirect_stderr(io.StringIO()) as err,
                    ):
                        self.assertEqual(launcher.main(), 28)
                        self.assertEqual(err.getvalue(), "spawn-failed\n")
                    self.assertEqual(
                        {s: signal.getsignal(s) for s in previous}, previous
                    )
                    self.assertEqual(len(children), 1)
                    child = children[0]
                    self.assert_child_gone(child.pid)
                    with self.assertRaises(ProcessLookupError):
                        os.killpg(child.pid, 0)
                    self.assertTrue(
                        all(
                            stream.closed
                            for stream in (child.stdin, child.stdout, child.stderr)
                        )
                    )
                    self.assertEqual(set(os.listdir("/proc/self/fd")), before)
                finally:
                    for child in children:
                        if child.poll() is None:
                            os.killpg(child.pid, signal.SIGKILL)
                            child.wait()
                        for stream in (child.stdin, child.stdout, child.stderr):
                            stream.close()

    def test_signal_before_spawn(self):
        import signal

        launcher = self.load_launcher()
        marker = self.root / "marker"
        self.plan["argv"] = [
            sys.executable,
            "-c",
            "import pathlib,sys; pathlib.Path(sys.argv[1]).touch()",
            str(marker),
        ]
        with (
            patch.object(
                launcher,
                "after_open_cwd",
                side_effect=lambda: os.kill(os.getpid(), signal.SIGTERM),
            ),
            patch.object(launcher.subprocess, "Popen") as spawn,
            self.assertRaises(launcher.Refusal) as error,
        ):
            launcher.run(self.plan)
        self.assertEqual(error.exception.reason, "interrupted")
        self.assertFalse(marker.exists())
        spawn.assert_not_called()

    def test_read_failure_cleans_child(self):
        """Inject a read failure in the loop only; setup failures are tested separately."""
        import contextlib
        import io
        import signal

        launcher = self.load_launcher()
        self.plan["argv"] = [
            sys.executable,
            "-c",
            "import os,time; os.write(1,b'x'); time.sleep(30)",
        ]
        children = []
        real_popen = subprocess.Popen

        def spawn(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            children.append(child)
            return child

        def cleanup():
            for child in children:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream:
                        stream.close()

        self.addCleanup(cleanup)
        read_patch = patch.object(launcher.os, "read", side_effect=OSError("private"))
        self.addCleanup(read_patch.stop)
        with (
            patch.object(launcher.subprocess, "Popen", side_effect=spawn),
            patch.object(launcher, "after_spawn", side_effect=read_patch.start),
            patch.object(launcher, "read_plan", return_value=b"{}"),
            patch.object(launcher, "validate", return_value=self.plan),
            patch.object(sys, "argv", ["launcher", "-"]),
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(launcher.main(), 28)
            self.assertEqual(err.getvalue(), "spawn-failed\n")
        self.assertEqual(len(children), 1)
        self.assert_child_gone(children[0].pid)
        self.assertIsNotNone(children[0].returncode)

    def test_invalid_plans(self):
        for key, value, code in [
            ("format", 2, 21),
            ("argv", ["bad\0arg"], 22),
            ("cwd", "relative", 24),
            ("timeout", True, 26),
            ("environment", "PATH", 23),
        ]:
            plan = dict(self.plan, **{key: value})
            with self.subTest(key=key):
                self.assertEqual(self.run_plan(plan).returncode, code)

    def test_execution_and_output_cap(self):
        self.plan["argv"] = [
            sys.executable,
            "-c",
            'import sys; sys.stdout.write("x"*300000)',
        ]
        result = self.run_plan()
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(result.stdout)
        self.assertTrue(record["stdout_truncated"])
        self.assertNotIn("xxxx", result.stdout)

    def test_input_environment_and_arguments(self):
        target = self.root / "result.json"
        helper = self.root / "child.py"
        helper.write_text(
            'import json,os,sys\nopen(sys.argv[1],"w").write(json.dumps([sys.argv[2:],sys.stdin.read(),sorted(os.environ)]))\n'
        )
        args = ["-x", "$(bad)", "a\nb", "'quote'"]
        self.plan.update(
            argv=[sys.executable, str(helper), str(target), *args],
            stdin=True,
            stdin_bytes=4,
            stdin_text="text",
            environment=["PATH"],
        )
        result = self.run_plan()
        self.assertEqual(result.returncode, 0, result.stderr)
        actual = json.loads(target.read_text())
        self.assertEqual(actual[:2], [args, "text"])
        self.assertNotIn("HOME", actual[2])

    def test_symlink_plan_refused(self):
        source = self.root / "plan"
        source.write_text(json.dumps(self.plan))
        source.chmod(0o600)
        link = self.root / "link"
        link.symlink_to(source)
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), str(link)], capture_output=True, check=False
        )
        self.assertEqual(result.returncode, 15)

    def test_timeout_kills_grandchild(self):
        marker = self.root / "late"
        helper = self.root / "child.py"
        helper.write_text(
            'import subprocess,sys,time\nsubprocess.Popen([sys.executable,"-c",sys.argv[1]])\ntime.sleep(20)\n'
        )
        code = (
            "import time,pathlib; time.sleep(3); pathlib.Path("
            + repr(str(marker))
            + ').write_text("alive")'
        )
        self.plan.update(argv=[sys.executable, str(helper), code], timeout=1)
        result = self.run_plan()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["timed_out"])
        import time

        time.sleep(3)
        self.assertFalse(marker.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs procfs")
    def test_exited_child_cleans_pipe_holding_grandchild(self):
        self.plan["argv"] = [
            sys.executable,
            "-c",
            "import subprocess,sys; p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); print(p.pid, flush=True)",
        ]
        output = self.root / "output"
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), "-", "--save-output", str(output)],
            input=json.dumps(self.plan),
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(result.stdout)
        self.assertFalse(record["timed_out"])
        self.assertTrue(record["group_signaled"])
        pid = int(json.loads(output.read_text())["stdout"].strip())
        import time

        for _ in range(50):
            try:
                state = Path(f"/proc/{pid}/stat").read_text().split(") ")[1][0]
            except FileNotFoundError:
                break
            if state == "Z":
                break
            time.sleep(0.02)
        else:
            self.fail("grandchild remains running")

    def test_writable_plan_has_specific_refusal(self):
        path = self.root / "plan"
        path.write_text(json.dumps(self.plan))
        path.chmod(0o664)
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), str(path)],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 17)
        self.assertEqual(
            result.stderr,
            "plan-writable-by-others: do not reuse this file; copy the reviewed plan to a new file created owner-only (umask 077) and launch that\n",
        )

    def test_digest_match_mismatch_and_invalid(self):
        marker = self.root / "marker"
        plan = dict(
            self.plan,
            argv=[sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"],
        )
        raw = json.dumps(plan).encode()
        digest = hashlib.sha256(raw).hexdigest()

        def invoke(value, data=raw):
            return subprocess.run(
                [sys.executable, str(LAUNCHER), "-", "--expect-digest", value],
                input=data,
                capture_output=True,
                timeout=10,
                check=False,
            )

        bad = invoke("0" * 64)
        self.assertEqual((bad.returncode, bad.stderr), (32, b"plan-digest-mismatch\n"))
        self.assertFalse(marker.exists())
        for value in ("A" * 64, "a" * 63, "g" * 64, ""):
            invalid = invoke(value)
            self.assertEqual(
                (invalid.returncode, invalid.stderr), (31, b"digest-invalid\n")
            )
        good = invoke(digest)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(json.loads(good.stdout)["plan_digest"], digest)
        self.assertTrue(marker.exists())

    def test_digest_rejects_swap_through_held_writable_descriptor(self):
        """Without a pinned digest a swapped plan runs: historical writers remain a risk."""
        path = self.root / "plan"
        marker = self.root / "marker"
        path.write_text(json.dumps(self.plan))
        path.chmod(0o660)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        fd = os.open(path, os.O_RDWR)
        try:
            path.chmod(0o600)
            swapped = dict(
                self.plan,
                argv=[sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"],
            )
            os.ftruncate(fd, 0)
            os.write(fd, json.dumps(swapped).encode())

            def invoke(*args):
                return subprocess.run(
                    [sys.executable, str(LAUNCHER), str(path), *args],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )

            refused = invoke("--expect-digest", digest)
            self.assertEqual(
                (refused.returncode, refused.stderr), (32, b"plan-digest-mismatch\n")
            )
            self.assertFalse(marker.exists())
            self.assertEqual(invoke().returncode, 0)
            self.assertTrue(marker.exists())
        finally:
            os.close(fd)

    def test_plan_path_components(self):
        launcher = self.load_launcher()
        directory = self.root / "real" / "deep"
        directory.mkdir(parents=True)
        directory.parent.chmod(0o755)
        directory.chmod(0o755)
        path = directory / "plan"
        path.write_text("{}")
        path.chmod(0o600)
        link = self.root / "link"
        link.symlink_to(directory.parent)
        final = self.root / "final"
        final.symlink_to(path)
        for unsafe in (link / "deep" / "plan", final):
            with self.subTest(unsafe=unsafe):
                with self.assertRaises(launcher.Refusal) as err:
                    launcher.read_plan(str(unsafe))
                self.assertEqual(err.exception.reason, "plan-not-regular-or-symlink")
        self.assertEqual(launcher.read_plan(str(path)), b"{}")
        self.assertEqual(launcher.read_plan(os.path.relpath(path)), b"{}")

    def test_signal_after_run_refuses(self):
        import signal

        launcher = self.load_launcher()
        with (
            patch.object(
                launcher,
                "after_run",
                lambda: os.kill(os.getpid(), signal.SIGTERM),
                create=True,
            ),
            self.assertRaises(launcher.Refusal) as err,
        ):
            launcher.run(self.plan)
        self.assertEqual(err.exception.reason, "interrupted")
        self.assertEqual(launcher.REASONS[err.exception.reason], 30)

    def test_plan_modified_during_read(self):
        launcher = self.load_launcher()
        path = self.root / "plan"
        path.write_text(json.dumps(self.plan))
        path.chmod(0o600)

        def append():
            with path.open("ab") as stream:
                stream.write(b" ")

        def hook():
            thread = threading.Thread(target=append)
            thread.start()
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())

        with (
            patch.object(launcher, "after_plan_read", hook),
            self.assertRaises(launcher.Refusal) as refusal,
        ):
            launcher.read_plan(str(path))
        self.assertEqual(refusal.exception.reason, "plan-unreadable")

    def test_stdin_size_limit(self):
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), "-"],
            input=b"x" * 1048577,
            capture_output=True,
            check=False,
        )
        self.assertEqual((result.returncode, result.stderr), (18, b"plan-too-large\n"))

    def test_save_output_is_private_and_exclusive(self):
        import os

        path = self.root / "capture"
        old = os.umask(0)
        try:
            result = subprocess.run(
                [sys.executable, str(LAUNCHER), "-", "--save-output", str(path)],
                input=json.dumps(self.plan),
                text=True,
                capture_output=True,
                check=False,
            )
        finally:
            os.umask(old)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), "-", "--save-output", str(path)],
            input=json.dumps(self.plan),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            (result.returncode, result.stderr), (27, "save-output-invalid\n")
        )

    def test_path_resolution(self):
        import os

        binary = self.root / "only-here"
        binary.write_text("#!/bin/sh\nexit 0\n")
        binary.chmod(0o700)
        self.plan["argv"] = [binary.name]
        old = os.environ.get("PATH")
        os.environ["PATH"] = str(self.root)
        try:
            self.plan["environment"] = []
            self.assertEqual(self.run_plan().returncode, 28)
            self.plan["environment"] = ["PATH"]
            self.assertEqual(self.run_plan().returncode, 0)
        finally:
            if old is None:
                del os.environ["PATH"]
            else:
                os.environ["PATH"] = old

    def test_cwd_symlink_component_refused(self):
        link = self.root / "link"
        link.symlink_to(self.root)
        self.plan["cwd"] = str(link)
        result = self.run_plan()
        self.assertEqual((result.returncode, result.stderr), (24, "cwd-invalid\n"))

    def test_escaped_pipe_holder_is_abandoned(self):
        import os
        import signal
        import time

        pidfile = self.root / "pid"
        code = f"import os,time,pathlib; os.setsid(); pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())); time.sleep(30)"
        self.plan.update(
            argv=[
                sys.executable,
                "-c",
                (
                    "import subprocess,sys,pathlib,time; subprocess.Popen([sys.executable,'-c',sys.argv[1]]); "
                    'exec("while not pathlib.Path(sys.argv[2]).exists(): time.sleep(.01)")'
                ),
                code,
                str(pidfile),
            ],
            timeout=3600,
        )
        start = time.monotonic()

        def cleanup_holder():
            if pidfile.exists():
                try:
                    os.kill(int(pidfile.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

        self.addCleanup(cleanup_holder)
        try:
            result = self.run_plan()
            self.assertLess(time.monotonic() - start, 5)
            record = json.loads(result.stdout)
            self.assertTrue(record["streams_abandoned"])
            self.assertTrue(record["stdout_truncated"])
        finally:
            cleanup_holder()

    def test_cwd_descriptor_closed_after_exec(self):
        cwd_stat = self.root.stat()
        code = """
import json, os, stat, sys
device, inode = map(int, sys.argv[1:])
os.chdir('/')
found = []
fds = os.listdir('/proc/self/fd') if sys.platform.startswith('linux') else range(3, 256)
for entry in fds:
    fd = int(entry)
    if fd < 3:
        continue
    try:
        target = os.readlink('/proc/self/fd/' + str(fd)) if sys.platform.startswith('linux') else ''
        info = os.fstat(fd)
    except OSError:
        continue
    if stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == (device, inode):
        found.append([fd, target])
print(json.dumps(found))
"""
        self.plan["argv"] = [
            sys.executable,
            "-c",
            code,
            str(cwd_stat.st_dev),
            str(cwd_stat.st_ino),
        ]
        output = self.root / "output"
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), "-", "--save-output", str(output)],
            input=json.dumps(self.plan),
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["exit_status"], 0)
        self.assertEqual(json.loads(json.loads(output.read_text())["stdout"]), [])

    def test_cwd_race_pins_open_directory(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("launcher", LAUNCHER)
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)
        original = self.root / "original"
        evil = self.root / "evil"
        original.mkdir()
        original.chmod(0o755)
        evil.mkdir()
        evil.chmod(0o755)
        marker = self.root / "marker"
        for directory, value in ((original, "original"), (evil, "evil")):
            runner = directory / "runner"
            runner.write_text(
                f"#!{sys.executable}\nopen({str(marker)!r}, 'w').write({value!r})\n"
            )
            runner.chmod(0o755)

        def swap():
            original.rename(self.root / "moved")
            original.symlink_to(evil)

        launcher.after_open_cwd = swap
        self.plan.update(cwd=str(original), argv=["./runner"])
        launcher.run(self.plan)
        self.assertTrue(original.is_symlink())
        self.assertEqual(marker.read_text(), "original")

    def test_cwd_permissions(self):
        directory = self.root / "permissions"
        directory.mkdir()
        self.plan["cwd"] = str(directory)
        directory.chmod(0o777)
        result = self.run_plan()
        self.assertEqual(
            (result.returncode, result.stderr),
            (24, "cwd-invalid: directory is writable by others (chmod go-w DIR)\n"),
        )
        directory.chmod(0o775)
        self.assertEqual(self.run_plan().returncode, 0)

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs procfs")
    def test_group_signals_precede_reap(self):
        import importlib.util
        import os
        import signal
        from unittest.mock import patch

        spec = importlib.util.spec_from_file_location("launcher", LAUNCHER)
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)
        pidfile = self.root / "grandchild"
        code = f"import os,time,pathlib; pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())); time.sleep(30)"
        self.plan["argv"] = [
            sys.executable,
            "-c",
            "import subprocess,sys,pathlib,time; subprocess.Popen([sys.executable,'-c',sys.argv[1]]); exec('while not pathlib.Path(sys.argv[2]).exists(): time.sleep(.01)')",
            code,
            str(pidfile),
        ]

        def cleanup_grandchild():
            if pidfile.exists():
                try:
                    os.kill(int(pidfile.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

        self.addCleanup(cleanup_grandchild)
        events = []
        real_killpg = os.killpg
        real_wait = subprocess.Popen.wait

        def killpg(pid, sig):
            events.append(
                ("signal", sig, Path(f"/proc/{pid}/stat").read_text().split(") ")[1][0])
            )
            return real_killpg(pid, sig)

        def wait(child, *args, **kwargs):
            events.append(("reap",))
            return real_wait(child, *args, **kwargs)

        with (
            patch.object(launcher.os, "killpg", side_effect=killpg),
            patch.object(subprocess.Popen, "wait", wait),
        ):
            launcher.run(self.plan)
        self.assertEqual(events[0], ("signal", signal.SIGTERM, "Z"))
        self.assertEqual(events[-1], ("reap",))
        pid = int(pidfile.read_text())
        try:
            state = Path(f"/proc/{pid}/stat").read_text().split(") ")[1][0]
        except FileNotFoundError:
            state = "Z"
        self.assertEqual(state, "Z")

    def test_sigterm_ignoring_child_is_killed(self):
        import time

        self.plan.update(
            argv=[
                sys.executable,
                "-c",
                "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)",
            ],
            timeout=1,
        )
        start = time.monotonic()
        result = self.run_plan()
        self.assertLess(time.monotonic() - start, 4)
        record = json.loads(result.stdout)
        self.assertTrue(record["timed_out"])
        self.assertEqual(record["signal"], 9)

    def test_environment_is_exact(self):
        import os
        from unittest.mock import patch

        target = self.root / "environment"
        self.plan.update(
            argv=[
                sys.executable,
                "-c",
                "import os,sys; open(sys.argv[1], 'w').write('\\n'.join(sorted(os.environ)))",
                str(target),
            ],
            environment=["ALLOWED", "ABSENT_EXAMPLE"],
        )
        with patch.dict(
            os.environ, {"ALLOWED": "yes", "SECRET_ONE": "x", "SECRET_TWO": "y"}
        ):
            self.assertEqual(self.run_plan().returncode, 0)
        self.assertEqual(target.read_text().splitlines(), ["ALLOWED", "LC_CTYPE"])

    def test_saved_output_cap_and_flood_timeout(self):
        output = self.root / "capture"
        self.plan.update(
            argv=[
                sys.executable,
                "-c",
                "import os; os.write(1,b'x'*3000000); os.write(2,b'y'*3000000)",
            ],
            timeout=5,
        )
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), "-", "--save-output", str(output)],
            input=json.dumps(self.plan),
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        record = json.loads(result.stdout)
        saved = json.loads(output.read_text())
        for name in ("stdout", "stderr"):
            self.assertEqual(len(saved[name]), 262144)
            self.assertEqual(record[name + "_bytes"], 3000000)
        self.plan.update(
            argv=[
                sys.executable,
                "-c",
                "import os; exec(\"while True: os.write(1,b'x'*65536)\")",
            ],
            timeout=1,
        )
        self.assertTrue(json.loads(self.run_plan().stdout)["timed_out"])

    def test_interrupt_cleans_group(self):
        import os
        import signal
        import time

        pidfile = self.root / "child-pid"
        self.plan.update(
            argv=[
                sys.executable,
                "-c",
                f"import os,pathlib,time; pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid())); time.sleep(30)",
            ],
            timeout=30,
        )
        proc = subprocess.Popen(
            [sys.executable, str(LAUNCHER), "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        proc.stdin.write(json.dumps(self.plan))
        proc.stdin.close()
        for _ in range(100):
            if pidfile.exists():
                break
            time.sleep(0.02)
        self.assertTrue(pidfile.exists())
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=5), 30)
        self.assertEqual(proc.stdout.read(), "")
        self.assertEqual(proc.stderr.read(), "interrupted\n")
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pidfile.read_text()), 0)
        proc.stdout.close()
        proc.stderr.close()

    def test_packaging_excludes_tools(self):
        import runpy

        config = runpy.run_path(str(ROOT / "setup.py"))
        self.assertNotIn("tools", config["TREES"])
        self.assertNotIn("tools", (ROOT / "MANIFEST.in").read_text())
        self.assertFalse(
            any(
                p.startswith("tools/")
                for p in json.loads((ROOT / "manifest.json").read_text())["files"]
            )
        )
        import tomllib

        project = tomllib.loads((ROOT / "pyproject.toml").read_text())
        self.assertNotIn("tools", project["tool"]["setuptools"]["packages"])
