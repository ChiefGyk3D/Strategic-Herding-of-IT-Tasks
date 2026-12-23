"""Rootless Podman policy and CLI (#354). No container engine or network required."""

import io
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from types import SimpleNamespace
from unittest.mock import Mock, patch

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
        env_file = self.tree.parent / "run.env"
        args = build_command(cfg, ["build", "--flag", "a b"], env_file=env_file)
        name = args[args.index("--name") + 1]
        self.assertRegex(name, r"^shit-podman-[0-9a-f]{32}$")
        self.assertNotIn(name, build_command(cfg, ["build"], env_file=env_file))
        self.assertEqual(
            args,
            [
                "podman",
                "run",
                "--rm",
                "--name",
                name,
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
                "--env-file",
                str(env_file),
                "--",
                IMAGE,
                "build",
                "--flag",
                "a b",
            ],
        )

    def test_env_file_required_only_for_validated_environment(self):
        cfg = self.config(env={"BUILD": "yes"})
        for path in (None, Path("relative")):
            with self.assertRaises(PodmanError):
                build_command(cfg, ["build"], env_file=path)
        with self.assertRaises(PodmanError):
            build_command(self.config(), ["build"], env_file=self.tree / "unvalidated")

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
        for sep in ("\r", "\n"):
            self.refuse(env={"BUILD": f"ok{sep}OTHER=value"})

    def test_secret_name_components(self):
        for token in (
            "TOKEN",
            "SECRET",
            "PASSWORD",
            "PASSWD",
            "PASS",
            "KEY",
            "APIKEY",
            "CREDENTIAL",
            "CREDENTIALS",
            "AUTH",
            "AUTHORIZATION",
            "COOKIE",
            "SESSION",
            "PRIVATE",
            "SIGNING",
            "API_KEY",
        ):
            for name in (token, f"{token}_ID", f"APP_{token}_ID", f"APP_{token}"):
                self.refuse(env={name: "credential"})
        self.config(env={"KEYBOARD": "us", "COMPASS_MODE": "on"})

    def test_nested_external_hardlink(self):
        nested = self.tree / "nested"
        nested.mkdir()
        cfg = self.config()
        with TemporaryDirectory(dir=self.tree.parent) as outside:
            source = Path(outside) / "external"
            source.touch()
            (nested / "alias").hardlink_to(source)
            with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                self.config()
            with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                build_command(cfg, ["build"])

    def test_special_filesystem_entries_refused(self):
        nested = self.tree / "nested"
        nested.mkdir()
        cfg = self.config()

        fifo = nested / "pipe"
        os.mkfifo(fifo)
        try:
            with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                self.config()
            with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                build_command(cfg, ["build"])
        finally:
            fifo.unlink()

        sock_path = nested / "sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.bind(str(sock_path))
            try:
                with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                    self.config()
                with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                    build_command(cfg, ["build"])
            finally:
                sock_path.unlink()

        probe = nested / "entry"
        probe.touch()
        real_stat = podman.os.stat
        for fake_mode in (stat.S_IFCHR | 0o600, stat.S_IFBLK | 0o600, 0):

            def special_stat(path, *args, fake_mode=fake_mode, **kwargs):
                info = real_stat(path, *args, **kwargs)
                if path == "entry":
                    return SimpleNamespace(st_mode=fake_mode, st_nlink=1)
                return info

            with (
                self.subTest(fake_mode=oct(fake_mode)),
                patch("shit.podman.os.stat", side_effect=special_stat),
            ):
                with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                    self.config()
                with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                    build_command(cfg, ["build"])

    def test_replacement_before_command_build_is_refused(self):
        tree = self.tree / "checkout"
        tree.mkdir(mode=0o700)
        cfg = self.config(worktree=tree)
        tree.rename(self.tree / "original")
        tree.mkdir(mode=0o700)
        with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
            build_command(cfg, ["build"])

    def test_entry_limit_spans_directories_and_skips_symlink_targets(self):
        nested = self.tree / "nested"
        nested.mkdir()
        (nested / "loop").symlink_to(self.tree)
        with patch.object(podman, "_MAX_WORKTREE_ENTRIES", 2):
            self.config()
            (nested / "extra").touch()
            self.refuse()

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
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": "/home/test",
            "XDG_RUNTIME_DIR": "/run/user/1000",
        }
        env = dict(
            keep, CONTAINER_HOST="remote", DOCKER_HOST="remote", EXAMPLE_TOKEN="test"
        )
        self.assertEqual(client_env(env), keep)

    def test_client_path_is_fixed(self):
        for env in ({"PATH": "/attacker/bin"}, {}):
            with self.subTest(env=env):
                self.assertEqual(
                    client_env(env)["PATH"], "/usr/local/bin:/usr/bin:/bin"
                )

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
        self.stderr = None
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


class BinaryTests(unittest.TestCase):
    def test_caller_path_is_ignored(self):
        with TemporaryDirectory() as directory, patch.dict(os.environ, PATH=directory):
            fake = Path(directory) / "podman"
            fake.touch(mode=0o755)
            with (
                patch("os.getuid", return_value=1000),
                patch("os.geteuid", return_value=1000),
                patch.object(Path, "lstat", side_effect=FileNotFoundError),
                patch("subprocess.Popen") as popen,
                self.assertRaises(podman_run._CliError),
            ):
                podman_run._check(client_env(os.environ))
            popen.assert_not_called()

    def test_system_path_metadata(self):
        binary = Path("/usr/local/bin/podman")

        def metadata(path):
            kind = stat.S_IFREG if path == binary else stat.S_IFDIR
            return SimpleNamespace(st_uid=0, st_mode=kind | 0o755)

        with (
            patch.object(Path, "lstat", metadata),
            patch("os.access", return_value=True),
        ):
            self.assertEqual(podman_run._podman_binary(), str(binary))
        for target in (binary, *binary.parents):
            for uid, mode in (
                (1, 0o755),
                (0, 0o775),
                (0, 0o757),
                (0, 0o4755),
                (0, 0o2755),
                (0, 0o644),
            ):

                def unsafe(path, target=target, uid=uid, mode=mode):
                    info = metadata(path)
                    if path == target:
                        info.st_uid = uid
                        info.st_mode = stat.S_IFMT(info.st_mode) | mode
                    return info

                with (
                    self.subTest(target=target, uid=uid, mode=mode),
                    patch.object(Path, "lstat", unsafe),
                    patch("os.access", return_value=True),
                    self.assertRaises(podman_run._CliError),
                ):
                    podman_run._podman_binary()


_REAL_FLAGS = sys.flags


class _FlagsProxy:
    """Override only sys.flags.isolated while keeping every interpreter flag."""

    def __init__(self, *, isolated: int):
        self.isolated = isolated

    def __getattr__(self, name: str):
        return getattr(_REAL_FLAGS, name)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ))
        for key in ("PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME"):
            os.environ.pop(key, None)
        self.enterContext(
            patch.object(podman_run.sys, "flags", _FlagsProxy(isolated=1))
        )
        self.binary = self.enterContext(
            patch.object(podman_run, "_podman_binary", return_value="/usr/bin/podman")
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
        self.remove = self.enterContext(patch("subprocess.run"))
        self.remove.return_value.returncode = 0
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))

    def test_patched_flags_preserve_interpreter_attributes(self):
        for isolated in (1, 0):
            with (
                self.subTest(isolated=isolated),
                patch.object(podman_run.sys, "flags", _FlagsProxy(isolated=isolated)),
            ):
                self.assertEqual(podman_run.sys.flags.isolated, isolated)
                self.assertEqual(
                    podman_run.sys.flags.ignore_environment,
                    _REAL_FLAGS.ignore_environment,
                )
                for attr in dir(_REAL_FLAGS):
                    if attr.startswith("_") or attr == "isolated":
                        continue
                    expected = getattr(_REAL_FLAGS, attr)
                    if not callable(expected):
                        self.assertEqual(getattr(podman_run.sys.flags, attr), expected)

    def test_unisolated_main_refused_without_python_env_vars(self):
        with patch.object(podman_run.sys, "flags", _FlagsProxy(isolated=0)):
            self.assertEqual(podman_run.main(["--check"]), 2)
        self.assertIn("python3 -I", self.err.getvalue())
        self.popen.assert_not_called()

    def test_unisolated_python_environment_refused_before_probe(self):
        for key in ("PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME"):
            with (
                self.subTest(key=key),
                patch.dict(os.environ, {key: "/attacker/bin"}),
                patch.object(podman_run.sys, "flags", _FlagsProxy(isolated=0)),
            ):
                self.assertEqual(podman_run.main(["--check"]), 2)
                self.assertIn("python3 -I", self.err.getvalue())
                self.popen.assert_not_called()

    def test_isolated_check_ignores_python_environment(self):
        with (
            patch.dict(os.environ, PYTHONPATH="/attacker/bin"),
            patch.object(podman_run.sys, "flags", _FlagsProxy(isolated=1)),
        ):
            self.assertEqual(podman_run.main(["--check"]), 0)
        self.assertNotIn("PYTHONPATH", self.popen.call_args.kwargs["env"])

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
        self.binary.side_effect = podman_run._CliError("Podman unavailable")
        self.assertEqual(podman_run.main(["--check"]), 2)
        self.binary.side_effect = None
        self.euid = 0
        self.assertEqual(podman_run.main(["--check"]), 2)
        self.euid = 1000
        self.uid = 0
        self.assertEqual(podman_run.main(["--check"]), 2)
        self.popen.assert_not_called()

    def test_info_timeout(self):
        proc = _FakeProc(0, b"")
        self.popen.side_effect = [proc]
        with patch.object(podman_run, "time") as clock:
            clock.monotonic.return_value = 0

            def wait_timeout(*args, **kwargs):
                clock.monotonic.return_value = 11
                raise TimeoutError

            self.wait_unreaped.side_effect = wait_timeout
            self.assertEqual(podman_run.main(["--check", "--json"]), 2)
        result = json.loads(self.out.getvalue())
        self.assertIs(result["ready"], False)
        self.assertEqual(result["error"], "Podman info timed out")
        self.killpg.assert_called_once_with(424242, signal.SIGKILL)
        self.assertTrue(proc.stdout.closed)

    def test_info_interrupted_kills_probe_group(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            for extra in ([], ["--json"]):
                with self.subTest(sig=sig, extra=extra):
                    self.killpg.reset_mock()
                    previous = signal.getsignal(sig)
                    procs = []

                    def launch(*args, sig=sig, procs=procs, **kwargs):
                        proc = _FakeProc(0, INFO.encode())
                        procs.append(proc)
                        signal.raise_signal(sig)
                        return proc

                    self.popen.side_effect = launch
                    with (
                        redirect_stdout(io.StringIO()) as out,
                        redirect_stderr(io.StringIO()) as err,
                    ):
                        self.assertEqual(
                            podman_run.main(["--check", *extra]), 128 + sig
                        )
                    self.killpg.assert_called_once_with(424242, signal.SIGKILL)
                    self.assertTrue(procs[0].stdout.closed)
                    self.assertEqual(signal.getsignal(sig), previous)
                    if extra:
                        payload = json.loads(out.getvalue())
                        self.assertEqual(
                            payload,
                            {"ready": False, "error": "Podman info interrupted"},
                        )
                    else:
                        self.assertIn("Podman info interrupted", err.getvalue())

    def test_info_interrupted_before_handler_restore_does_not_report_ready(self):
        previous = signal.getsignal(signal.SIGTERM)
        proc = _FakeProc(0, INFO.encode())
        real_close = proc.stdout.close

        def close_with_signal():
            real_close()
            signal.raise_signal(signal.SIGTERM)

        proc.stdout.close = close_with_signal
        self.popen.side_effect = [proc]
        self.assertEqual(podman_run.main(["--check"]), 128 + signal.SIGTERM)
        self.assertEqual(self.out.getvalue(), "")
        self.assertIn("Podman info interrupted", self.err.getvalue())
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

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

    def test_replacement_after_command_build_is_refused(self):
        parent = Path(self.enterContext(TemporaryDirectory()))
        tree = parent / "checkout"
        tree.mkdir(mode=0o700)

        def swap(*args, **kwargs):
            command = build_command(*args, **kwargs)
            tree.rename(parent / "original")
            tree.mkdir(mode=0o700)
            return command

        with patch.object(podman, "build_command", swap):
            args = ["--image", IMAGE, "--worktree", str(tree), "--", "build"]
            self.assertEqual(podman_run.main(args), 2)
        self.assertIn("unsafe worktree", self.err.getvalue())
        self.popen.assert_called_once()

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
        run_proc = _FakeProc(0, b"")
        run_proc.stderr = self.enterContext(TemporaryFile())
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
        # Simulate the full deadline passing during the run wait slice.
        real_wait = self.wait_unreaped._mock_wraps
        with patch.object(podman_run, "time") as clock:
            clock.monotonic.return_value = 0

            def wait_for_proc(proc, timeout):
                if proc is run_proc:
                    clock.monotonic.return_value = 6
                    raise TimeoutError("private-value")
                return real_wait(proc, timeout)

            self.wait_unreaped.side_effect = wait_for_proc
            self.assertEqual(podman_run.main(args), 124)
        self.assertGreater(run_proc.last_timeout, 0)
        self.assertLessEqual(run_proc.last_timeout, 5)
        call = self.popen.call_args
        self.assertIs(call.kwargs["start_new_session"], True)
        for arg in (
            "--cpus=0.5",
            "--network=pasta",
            "--memory=512m",
            "--pids-limit=64",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=32m",
            "--env-file",
        ):
            self.assertIn(arg, call.args[0])
        self.assertNotIn("private-value", self.err.getvalue())
        self.assert_removed(call)
        self.assertNotIn("BUILD=one=two", call.args[0])
        self.assertFalse(
            Path(call.args[0][call.args[0].index("--env-file") + 1]).exists()
        )

    def assert_removed(self, run):
        args = run.args[0]
        name = args[args.index("--name") + 1]
        self.remove.assert_called_once()
        call = self.remove.call_args
        self.assertEqual(call.args[0], [args[0], "rm", "-f", "-t", "0", name])
        self.assertEqual(call.kwargs["env"], run.kwargs["env"])
        self.assertTrue(0 < call.kwargs["timeout"] <= 10)
        self.assertEqual(self.killpg.call_count, 2)
        self.killpg.assert_called_with(424242, signal.SIGKILL)

    def test_failed_removal_precedes_client_cleanup(self):
        tree = self.enterContext(TemporaryDirectory())
        args = ["--image", IMAGE, "--worktree", tree, "--", "build"]
        for failure in (
            subprocess.CalledProcessError(1, "private-value"),
            subprocess.TimeoutExpired("private-value", 5),
            OSError("private-value"),
        ):
            with (
                self.subTest(failure=type(failure).__name__),
                patch.object(podman_run, "_remove", wraps=podman_run._remove) as remove,
                patch.object(
                    podman_run, "kill_and_reap", wraps=podman_run.kill_and_reap
                ) as kill,
                patch.object(
                    podman_run,
                    "_forward",
                    side_effect=subprocess.TimeoutExpired("run", 1),
                ),
                redirect_stderr(io.StringIO()) as err,
            ):
                cleanup = Mock()
                cleanup.attach_mock(remove, "remove")
                cleanup.attach_mock(kill, "kill")
                info_proc = _FakeProc(0, INFO.encode())
                proc = _FakeProc()
                self.popen.side_effect = [info_proc, proc]
                self.remove.side_effect = failure
                self.assertEqual(podman_run.main(args), 124)
                run = self.popen.call_args
                argv = run.args[0]
                name = argv[argv.index("--name") + 1]
                self.assertEqual(
                    cleanup.mock_calls,
                    [
                        unittest.mock.call.kill(info_proc),
                        unittest.mock.call.remove(argv[0], name, run.kwargs["env"]),
                        unittest.mock.call.kill(proc),
                    ],
                )
                self.assertTrue(self.remove.call_args.kwargs["check"])
                self.assertEqual(
                    err.getvalue(),
                    "podman_run: container removal failed\npodman_run: Podman run timed out\n",
                )

    def test_env_file_and_signals(self):
        tree = self.enterContext(TemporaryDirectory())
        args = [
            "--image",
            IMAGE,
            "--worktree",
            tree,
            "--env",
            "BUILD=a b=c",
            "--",
            "build",
        ]
        for sig in (None, signal.SIGTERM, signal.SIGINT):
            self.remove.reset_mock()
            self.killpg.reset_mock()
            previous = signal.getsignal(sig) if sig else None
            paths = []

            def launch(argv, sig=sig, paths=paths, **kwargs):
                if argv[1] == "info":
                    return _FakeProc(0, INFO.encode())
                self.assertNotIn("BUILD=a b=c", " ".join(argv))
                path = Path(argv[argv.index("--env-file") + 1])
                paths.append(path)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(path.read_bytes(), b"BUILD=a b=c\n")
                proc = _FakeProc()
                proc.stderr = self.enterContext(TemporaryFile())
                if sig:
                    signal.raise_signal(sig)
                return proc

            self.popen.side_effect = launch
            self.assertEqual(podman_run.main(args), 128 + sig if sig else 0)
            self.assertFalse(paths[0].exists())
            if sig:
                self.assert_removed(self.popen.call_args)
                self.assertEqual(signal.getsignal(sig), previous)
            else:
                self.remove.assert_not_called()

    def test_env_file_removed_on_launch_failure(self):
        tree = self.enterContext(TemporaryDirectory())
        args = [
            "--image",
            IMAGE,
            "--worktree",
            tree,
            "--env",
            "BUILD=one",
            "--",
            "build",
        ]
        self.popen.side_effect = [_FakeProc(0, INFO.encode()), OSError("private-value")]
        self.assertEqual(podman_run.main(args), 2)
        argv = self.popen.call_args.args[0]
        self.assertFalse(Path(argv[argv.index("--env-file") + 1]).exists())
        self.assertNotIn("private-value", self.err.getvalue())
        self.remove.assert_not_called()

    def test_per_stream_limit(self):
        tree = self.enterContext(TemporaryDirectory())
        args = ["--image", IMAGE, "--worktree", tree, "--", "build"]
        limit = podman_run.MAX_OUTPUT_BYTES
        for excess in (None, "stdout", "stderr"):
            self.remove.reset_mock()
            self.killpg.reset_mock()
            proc = _FakeProc(0, b"x" * limit + (b"!" if excess == "stdout" else b""))
            proc.stderr = self.enterContext(TemporaryFile())
            proc.stderr.write(b"y" * limit + (b"!" if excess == "stderr" else b""))
            proc.stderr.seek(0)
            self.popen.side_effect = [_FakeProc(0, INFO.encode()), proc]
            with (
                TemporaryFile("w+", encoding="utf-8") as out,
                TemporaryFile("w+", encoding="utf-8") as err,
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                self.assertEqual(podman_run.main(args), 2 if excess else 0)
                out.seek(0)
                err.seek(0)
                stdout, stderr = out.read(), err.read()
            run = self.popen.call_args
            for key in ("stdout", "stderr"):
                self.assertEqual(run.kwargs[key], subprocess.PIPE)
            self.assertTrue(proc.stdout.closed and proc.stderr.closed)
            if excess:
                self.assert_removed(run)
                self.assertIn("output exceeded size limit", stderr)
                self.assertNotIn("!", stdout + stderr)
                self.assertLessEqual(stdout.count("x"), limit)
                self.assertLessEqual(stderr.count("y"), limit)
            else:
                self.remove.assert_not_called()
                self.assertEqual((stdout, stderr), ("x" * limit, "y" * limit))

    def test_run_propagates_exit_status(self):
        tree = self.enterContext(TemporaryDirectory())
        run_proc = _FakeProc(7)
        run_proc.stderr = self.enterContext(TemporaryFile())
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

    def test_shebang_uses_absolute_isolated_python(self):
        script = Path(podman_run.__file__).read_text(encoding="utf-8")
        first_line = script.splitlines()[0]
        self.assertEqual(first_line, "#!/usr/bin/python3 -I")
        self.assertNotIn("/usr/bin/env", first_line)
        self.assertIn(
            "/usr/bin/python3 -I scripts/podman_run.py", podman_run._ISOLATION_ERROR
        )
