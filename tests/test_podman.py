"""Rootless Podman policy and CLI (#354). No container engine or network required."""

import io
import json
import subprocess
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from types import SimpleNamespace
from unittest.mock import patch

import _bootstrap  # noqa: F401

from scripts import podman_run
from shit import podman
from shit.podman import (
    PodmanConfig,
    PodmanError,
    build_command,
    client_env,
    parse_info_json,
)

IMAGE = "registry.example:5000/team/builder:1.0"
DIGEST = "builder@sha256:" + "a" * 64
INFO = json.dumps(
    {
        "host": {"security": {"rootless": True}, "cgroupVersion": "v2"},
        "version": {"Version": "5.4.0"},
    }
)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tree = Path(self.enterContext(TemporaryDirectory())).resolve()

    def config(self, **changes):
        return PodmanConfig(**dict({"image": IMAGE, "worktree": self.tree}, **changes))

    def refuse(self, **changes):
        with self.subTest(**changes), self.assertRaises(PodmanError):
            self.config(**changes)

    def test_command_preserves_argument_boundaries(self):
        cfg = self.config(env={"LABEL": "a b=c"})
        with self.assertRaises(FrozenInstanceError):
            cfg.network = "host"
        self.assertEqual(
            build_command(cfg, ["build", "--flag", "a b"]),
            [
                "podman",
                "run",
                "--rm",
                "--init",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--userns=keep-id",
                "--network=none",
                "--pids-limit=256",
                "--cpus=2",
                "--memory=2048m",
                "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m",
                f"--mount=type=bind,src={self.tree},dst=/work,rw",
                "--workdir=/work",
                "--env-host=false",
                "-e",
                "LABEL=a b=c",
                "--",
                IMAGE,
                "build",
                "--flag",
                "a b",
            ],
        )

    def test_worktree_checked_again_when_building_command(self):
        cfg = self.config()
        self.tree.chmod(0o755)
        with self.assertRaises(PodmanError):
            build_command(cfg, ["build"])

    def test_command_and_mount_validation(self):
        cfg = self.config(container_workdir="/custom")
        args = build_command(cfg, ["build"])
        self.assertIn("--workdir=/custom", args)
        self.assertIn(f"--mount=type=bind,src={self.tree},dst=/custom,rw", args)
        for path in ("relative", "/", "/work/../other", "/a,b", '/a"b'):
            self.refuse(container_workdir=path)
        for argv in ([], [""], "build", ["build", 1], ["build", "a\0b"]):
            with self.subTest(argv=argv), self.assertRaises(PodmanError):
                build_command(cfg, argv)

    def test_fixed_reasons_and_explicit_switches(self):
        error = PodmanError("private-value\n" * 100)
        self.assertTrue(error.reason.isprintable())
        self.assertNotIn("private-value", str(error))
        self.assertLess(len(error.reason), 128)
        for switch in ("allow_network", "allow_latest", "require_digest"):
            self.refuse(**{switch: "false"})
        self.refuse(env=["BAD"])

    def test_image_policy(self):
        self.config(image=DIGEST, require_digest=True)
        self.config(image="builder:latest", allow_latest=True)
        self.refuse(require_digest=True)
        for image in (
            "",
            "builder",
            "registry.example:5000/team/builder",
            "builder:latest",
            "-builder:1",
            "bad-:999/team:1",
            "registry:65536/team:1",
            "registry:0/team:1",
            "bad name:1",
            DIGEST[:-1],
            DIGEST + "a",
            DIGEST[:-1] + "z",
        ):
            self.refuse(image=image)

    def test_network_requires_consent_and_supported_mode(self):
        for mode in ("pasta", "slirp4netns"):
            self.refuse(network=mode)
            cfg = self.config(network=mode, allow_network=True)
            self.assertIn(f"--network={mode}", build_command(cfg, ["build"]))
        for mode in ("host", "bridge", "container:other"):
            self.refuse(network=mode, allow_network=True)

    def test_limits(self):
        for key, low, high in (
            ("cpus", 0.25, 16),
            ("memory_mb", 128, 65536),
            ("pids_limit", 16, 4096),
            ("tmpfs_mb", 16, 4096),
            ("timeout_s", 5, 7200),
        ):
            self.config(**{key: low})
            self.config(**{key: high})
            for value in (
                low - 0.01 if key == "cpus" else low - 1,
                high + 1,
                True,
                str(low),
            ):
                self.refuse(**{key: value})
            if key != "cpus":
                self.refuse(**{key: low + 0.5})
        self.refuse(cpus=float("nan"))
        self.refuse(cpus=float("inf"))

    def test_environment_policy(self):
        env = {"BUILD_2": "ok", "X" * 64: "ok"}
        cfg = self.config(env=env)
        env.clear()
        self.assertEqual(cfg.env["BUILD_2"], "ok")
        with self.assertRaises(TypeError):
            cfg.env["BUILD_2"] = "changed"
        for key in (
            "lower",
            "2BUILD",
            "BAD-KEY",
            "X" * 65,
            "AWS_REGION",
            "DOPPLER_PROJECT",
            "SSH_AUTH_SOCK",
            "A_TOKEN",
            "A_API_KEY",
            "A_PASSWORD",
            "A_SECRET",
            "A_PRIVATE_KEY",
        ):
            self.refuse(env={key: "test"})
        self.refuse(env={"BUILD": "a\0b"})
        self.refuse(env={"BUILD": 1})

    def test_worktree_path(self):
        link = self.tree / "link"
        target = self.tree / "target"
        target.mkdir(mode=0o700)
        link.symlink_to(target, target_is_directory=True)
        for path in (
            Path("."),
            Path("/"),
            Path.home(),
            link,
            target / "..",
            self.tree / "missing",
        ):
            self.refuse(worktree=path)
        for name in ('a"b', "a,b"):
            directory = self.tree / name
            directory.mkdir(mode=0o700)
            self.refuse(worktree=directory)

    def test_leaf_and_intermediate_directory_checks(self):
        child = self.tree / "child"
        child.mkdir(mode=0o700)
        link = self.tree / "alias"
        link.symlink_to(self.tree, target_is_directory=True)
        self.refuse(worktree=link / "child")
        with patch.object(Path, "home", return_value=child):
            self.refuse(worktree=child)
        child.chmod(0o770)
        with patch("shit.podman._private_group", return_value=True):
            self.config(worktree=child)
        with patch("shit.podman._private_group", return_value=False):
            self.refuse(worktree=child)
        child.chmod(0o700)
        real_stat = podman.os.fstat

        def foreign(fd):
            info = real_stat(fd)
            if info.st_ino == child.stat().st_ino:
                return SimpleNamespace(st_uid=info.st_uid + 1, st_mode=info.st_mode)
            return info

        with patch("shit.podman.os.fstat", side_effect=foreign):
            self.refuse(worktree=child)

    def test_private_group_membership(self):
        user = SimpleNamespace(pw_gid=20, pw_uid=42, pw_name="worker")
        group = SimpleNamespace(gr_name="worker", gr_mem=[])
        self.enterContext(patch("shit.podman.sys.platform", "linux"))
        self.enterContext(patch("shit.podman.pwd.getpwuid", return_value=user))
        self.enterContext(patch("shit.podman.grp.getgrgid", return_value=group))
        users = self.enterContext(
            patch("shit.podman.pwd.getpwall", return_value=[user])
        )
        self.assertTrue(podman._private_group(20))
        self.assertFalse(podman._private_group(21))
        group.gr_name = "shared"
        self.assertFalse(podman._private_group(20))
        group.gr_name = "worker"
        group.gr_mem.append("other")
        self.assertFalse(podman._private_group(20))
        group.gr_mem.clear()
        users.return_value.append(SimpleNamespace(pw_gid=20, pw_uid=43))
        self.assertFalse(podman._private_group(20))
        users.side_effect = OSError()
        self.assertFalse(podman._private_group(20))

    def test_writable_ancestors(self):
        child = self.tree / "child"
        child.mkdir(mode=0o700)
        self.tree.chmod(0o777)
        self.refuse(worktree=child)
        self.tree.chmod(0o770)
        with patch("shit.podman._private_group", return_value=False):
            self.refuse(worktree=child)
        with patch("shit.podman._private_group", return_value=True):
            self.config(worktree=child)


class ClientTests(unittest.TestCase):
    def test_client_environment_is_explicit(self):
        keep = {
            "PATH": "/bin",
            "HOME": "/home/test",
            "XDG_RUNTIME_DIR": "/run/user/1000",
        }
        env = dict(
            keep, CONTAINER_HOST="remote", DOCKER_HOST="remote", EXAMPLE_TOKEN="test"
        )
        self.assertEqual(client_env(env), keep)

    def test_info_requires_boolean_rootless(self):
        status = parse_info_json(INFO)
        self.assertEqual(status.version, "5.4.0")
        self.assertEqual(status.cgroup_version, "v2")
        self.assertEqual(status, parse_info_json(INFO.encode()))
        for raw in (
            "{}",
            "null",
            INFO + " " * (1024 * 1024),
            "bad",
            b"\xff",
            INFO.replace("true", "false"),
            INFO.replace("true", "1"),
            INFO.replace("true", '"true"'),
            INFO.replace("true", 'false, "rootless": true'),
            INFO.replace("{", '{"extra": 1e999, ', 1),
            INFO.replace("{", '{"extra": NaN, ', 1),
        ):
            with self.subTest(raw=raw), self.assertRaises(PodmanError):
                parse_info_json(raw)


class _FakeProc:
    def __init__(self, returncode=0, stdout=b""):
        self.returncode = None
        self._exit_status = returncode
        self._waitpid_lock = threading.Lock()
        self.pid = 424242
        self.args = ["podman"]
        self.stdout = None
        if stdout is not None:
            buf = TemporaryFile()  # noqa: SIM115 - closed by _check finally block
            buf.write(stdout)
            buf.seek(0)
            self.stdout = buf

    def wait(self, timeout=None):
        self.last_timeout = timeout
        self.returncode = self._exit_status
        return self.returncode


class CliTests(unittest.TestCase):
    def setUp(self):
        self.which = self.enterContext(
            patch("shutil.which", return_value="/usr/bin/podman")
        )
        # Mock identity only for the CLI probe. Directory ownership checks use the real UID.
        check = podman_run._check
        self.uid = self.euid = 1000

        def probe(env):
            with (
                patch("os.getuid", return_value=self.uid),
                patch("os.geteuid", return_value=self.euid),
            ):
                return check(env)

        self.enterContext(patch.object(podman_run, "_check", probe))
        # waitid observes an exited child. Only wait() collects its status.
        self.enterContext(patch("os.waitid", return_value=object()))
        self.wait_unreaped = self.enterContext(
            patch.object(podman_run, "wait_unreaped", wraps=podman_run.wait_unreaped)
        )
        self.killpg = self.enterContext(patch("os.killpg"))
        self.popen = self.enterContext(patch("subprocess.Popen"))
        self.popen.side_effect = lambda *a, **kw: _FakeProc(0, INFO.encode())
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))

    def test_check(self):
        self.assertEqual(podman_run.main(["--check", "--json"]), 0)
        self.assertIs(json.loads(self.out.getvalue())["rootless"], True)
        self.popen.assert_called_once()
        self.assertIn("info", self.popen.call_args.args[0])
        self.assertIs(self.popen.call_args.kwargs["start_new_session"], True)

    def test_rootful_refusal(self):
        self.popen.side_effect = lambda *a, **kw: _FakeProc(
            0, INFO.replace("true", "false").encode()
        )
        self.assertEqual(podman_run.main(["--check", "--json"]), 2)
        self.popen.assert_called_once()

    def test_root_or_missing_engine(self):
        self.which.return_value = "./podman"
        self.assertEqual(podman_run.main(["--check"]), 2)
        self.which.return_value = None
        self.assertEqual(podman_run.main(["--check"]), 2)
        self.which.return_value = "/usr/bin/podman"
        self.euid = 0
        self.assertEqual(podman_run.main(["--check"]), 2)
        self.euid = 1000
        self.uid = 0
        self.assertEqual(podman_run.main(["--check"]), 2)
        self.popen.assert_not_called()

    def test_info_timeout(self):
        self.wait_unreaped.side_effect = TimeoutError
        self.assertEqual(podman_run.main(["--check", "--json"]), 2)
        result = json.loads(self.out.getvalue())
        self.assertIs(result["ready"], False)
        self.assertEqual(result["error"], "Podman info timed out")
        self.killpg.assert_called_once()

    def test_info_oversized_refusal(self):
        big = b"x" * (1024 * 1024 + 64)
        self.popen.side_effect = lambda *a, **kw: _FakeProc(0, big)
        self.assertEqual(podman_run.main(["--check", "--json"]), 2)
        self.assertIs(json.loads(self.out.getvalue())["ready"], False)
        self.killpg.assert_called()

    def test_invalid_options_stop_before_launch(self):
        tree = self.enterContext(TemporaryDirectory())
        args = ["--image", IMAGE, "--worktree", tree]
        for extra in (
            [],
            ["--"],
            ["build"],
            ["--env", "BUILD", "--", "build"],
            ["--env", "BUILD=1", "--env", "BUILD=2", "--", "build"],
            ["--env", "BUILD_TOKEN=private-value", "--", "build"],
        ):
            with self.subTest(extra=extra):
                self.assertEqual(podman_run.main(args + extra), 2)
        self.assertNotIn("private-value", self.err.getvalue())
        self.popen.assert_not_called()

    def test_run_stops_on_preflight_failure(self):
        tree = self.enterContext(TemporaryDirectory())
        args = ["--image", IMAGE, "--worktree", tree, "--", "build"]
        for code, data in ((1, INFO), (0, INFO.replace("true", "false")), (0, "{}")):
            self.popen.reset_mock()
            self.popen.side_effect = [
                _FakeProc(code, data.encode()),
            ]
            self.assertEqual(podman_run.main(args), 2)
            self.popen.assert_called_once()
            self.assertEqual(
                self.popen.call_args.args[0],
                ["/usr/bin/podman", "info", "--format", "json"],
            )

    def test_run_timeout_and_options(self):
        tree = self.enterContext(TemporaryDirectory())
        run_proc = _FakeProc(0, None)
        self.wait_unreaped.side_effect = [None, TimeoutError("private-value")]
        self.popen.side_effect = [_FakeProc(0, INFO.encode()), run_proc]
        args = [
            "--image",
            DIGEST,
            "--require-digest",
            "--worktree",
            tree,
            "--cpus",
            "0.5",
            "--network",
            "pasta",
            "--allow-network",
            "--memory-mb",
            "512",
            "--pids-limit",
            "64",
            "--tmpfs-mb",
            "32",
            "--timeout",
            "6",
            "--env",
            "BUILD=one=two",
            "--",
            "build",
        ]
        self.assertEqual(podman_run.main(args), 124)
        self.wait_unreaped.assert_called_with(run_proc, 6)
        self.assertGreater(run_proc.last_timeout, 0)
        self.assertLessEqual(run_proc.last_timeout, 5)
        self.assertEqual(self.killpg.call_count, 2)
        call = self.popen.call_args
        self.assertIs(call.kwargs["start_new_session"], True)
        for arg in (
            "--cpus=0.5",
            "--network=pasta",
            "--memory=512m",
            "--pids-limit=64",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=32m",
            "BUILD=one=two",
        ):
            self.assertIn(arg, call.args[0])
        self.assertNotIn("private-value", self.err.getvalue())

    def test_run_propagates_exit_status(self):
        tree = self.enterContext(TemporaryDirectory())
        run_proc = _FakeProc(7, None)
        self.popen.side_effect = [_FakeProc(0, INFO.encode()), run_proc]
        args = ["--image", IMAGE, "--worktree", tree, "--", "build", "--flag"]
        self.assertEqual(podman_run.main(args), 7)
        info, run = self.popen.call_args_list
        self.assertIn("info", info.args[0])
        self.assertEqual(run.args[0][-4:], ["--", IMAGE, "build", "--flag"])
        self.assertGreater(run_proc.last_timeout, 0)
        for call in (info, run):
            self.assertIs(call.kwargs["shell"], False)
            self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)
            self.assertIs(call.kwargs["start_new_session"], True)
            self.assertLessEqual(
                set(call.kwargs["env"]), {"PATH", "HOME", "XDG_RUNTIME_DIR"}
            )
