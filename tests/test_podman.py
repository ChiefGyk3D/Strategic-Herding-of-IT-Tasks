"""Rootless Podman policy and CLI (#354). No container engine or network required."""

import io
import json
import os
import pwd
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
    DEFAULT_MOUNTS_FLAG,
    PodmanConfig,
    PodmanError,
    build_command,
    build_create_command,
    build_start_command,
    client_env,
    parse_info_json,
    parse_inspect_mounts,
    verify_mounts,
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
                "--default-mounts-file=/dev/null",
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

    def test_create_command_disables_default_mounts_and_omits_rm(self):
        cfg = self.config()
        args = build_create_command(cfg, ["build"], "shit-podman-abc123")
        self.assertEqual(
            args[:5],
            [
                "podman",
                "--default-mounts-file=/dev/null",
                "create",
                "--name",
                "shit-podman-abc123",
            ],
        )
        self.assertNotIn("--rm", args)
        for bad_name in ("", "-bad", "bad name", "bad/name", "x" * 129):
            with self.subTest(bad_name=bad_name), self.assertRaises(PodmanError):
                build_create_command(cfg, ["build"], bad_name)

    def test_start_command_disables_default_mounts(self):
        self.assertEqual(
            build_start_command("shit-podman-abc123", binary="/usr/bin/podman"),
            [
                "/usr/bin/podman",
                DEFAULT_MOUNTS_FLAG,
                "start",
                "--attach",
                "shit-podman-abc123",
            ],
        )
        for bad_name in ("", "-bad", "bad name", "bad/name", "x" * 129):
            with self.subTest(bad_name=bad_name), self.assertRaises(PodmanError):
                build_start_command(bad_name)
        for bad_binary in ("", "podman\0bad"):
            with self.subTest(bad_binary=bad_binary), self.assertRaises(PodmanError):
                build_start_command("shit-podman-abc123", binary=bad_binary)

    def test_parse_and_verify_inspect_mounts(self):
        cfg = self.config()
        valid_tmpfs = {
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=256m,rprivate,tmpcopyup"}
        }
        # Real Podman inspect omits tmpfs from Mounts and reports it in HostConfig.Tmpfs.
        valid = json.dumps(
            [
                {
                    "Mounts": [
                        {
                            "Type": "bind",
                            "Source": str(self.tree),
                            "Destination": "/work",
                        }
                    ],
                    "HostConfig": valid_tmpfs,
                }
            ]
        )
        parse_inspect_mounts(valid, cfg)
        parse_inspect_mounts(valid.encode("utf-8"), cfg)

        # Byte-normalized size and an engine that also echoes /tmp in Mounts are accepted.
        verify_mounts(
            cfg,
            {
                "Mounts": [
                    {"Type": "bind", "Source": str(self.tree), "Destination": "/work"},
                    {"Type": "tmpfs", "Source": "", "Destination": "/tmp"},
                ],
                "HostConfig": {
                    "Tmpfs": {
                        "/tmp": f"rw,noexec,nosuid,nodev,size={256 * 1024 * 1024}"
                    },
                    "VolumesFrom": None,
                },
            },
        )

        # Extra, duplicate, mismatched, or missing bind mounts must be rejected.
        bad_mount_lists = [
            [],
            [{"Type": "tmpfs", "Source": "", "Destination": "/tmp"}],
            [
                {"Type": "bind", "Source": str(self.tree), "Destination": "/work"},
                {"Type": "bind", "Source": "/etc", "Destination": "/host-etc"},
            ],
            [
                {"Type": "bind", "Source": str(self.tree), "Destination": "/work"},
                {"Type": "bind", "Source": str(self.tree), "Destination": "/work"},
            ],
            [
                {
                    "Type": "bind",
                    "Source": str(self.tree / "sub"),
                    "Destination": "/work",
                },
            ],
            [
                {"Type": "bind", "Source": str(self.tree), "Destination": "/work"},
                {"Type": "tmpfs", "Source": "/host", "Destination": "/tmp"},
            ],
        ]
        for mounts in bad_mount_lists:
            with (
                self.subTest(mounts=mounts),
                self.assertRaisesRegex(PodmanError, "^unexpected container mount$"),
            ):
                verify_mounts(cfg, {"Mounts": mounts, "HostConfig": valid_tmpfs})

        # Missing, extra, weakened, or mismatched HostConfig.Tmpfs / VolumesFrom must be rejected.
        valid_bind = [
            {"Type": "bind", "Source": str(self.tree), "Destination": "/work"}
        ]
        bad_host_configs = [
            None,
            {},
            {"Tmpfs": None},
            {"Tmpfs": {}},
            {
                "Tmpfs": {
                    "/tmp": "rw,noexec,nosuid,nodev,size=256m",
                    "/var/tmp": "rw,noexec,nosuid,nodev,size=16m",
                }
            },
            {"Tmpfs": {"/tmp": 123}},
            {"Tmpfs": {"/tmp": "rw,nosuid,nodev,size=256m"}},
            {"Tmpfs": {"/tmp": "rw,noexec,nodev,size=256m"}},
            {"Tmpfs": {"/tmp": "rw,noexec,nosuid,size=256m"}},
            {"Tmpfs": {"/tmp": "ro,noexec,nosuid,nodev,size=256m"}},
            {"Tmpfs": {"/tmp": "rw,noexec,exec,nosuid,nodev,size=256m"}},
            {"Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev"}},
            {"Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=512m"}},
            {"Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=256m,size=512m"}},
            {
                "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=256m"},
                "VolumesFrom": ["other"],
            },
        ]
        for host_cfg in bad_host_configs:
            container = {"Mounts": valid_bind}
            if host_cfg is not None:
                container["HostConfig"] = host_cfg
            with (
                self.subTest(host_cfg=host_cfg),
                self.assertRaisesRegex(PodmanError, "^unexpected container mount$"),
            ):
                verify_mounts(cfg, container)

        for payload in (
            "[]",
            "{}",
            "[{}]",
            '[{"Mounts": null}]',
            '[{"Mounts": {}}]',
            '[{"Mounts": []}, {"Mounts": []}]',
        ):
            with (
                self.subTest(payload=payload),
                self.assertRaisesRegex(PodmanError, "^unexpected container mount$"),
            ):
                parse_inspect_mounts(payload, cfg)

        for malformed in (
            "not json",
            b"\xff",
            '[{"Mounts": [], "Mounts": []}]',
            '[{"Mounts": [], "extra": NaN}]',
            " " * (1024 * 1024 + 1),
        ):
            with (
                self.subTest(malformed=malformed),
                self.assertRaisesRegex(PodmanError, "^invalid Podman inspect$"),
            ):
                parse_inspect_mounts(malformed, cfg)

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
        for sep in ("\r", "\n", "\t", "\x1b", "\x07", "\u202e"):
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

    def test_worktree_scan_depth_limit(self):
        nested = self.tree / "a" / "b"
        nested.mkdir(parents=True)
        with patch.object(podman, "_MAX_WORKTREE_DEPTH", 1):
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

    def test_home_ancestor_worktree_refused(self):
        nested_home = self.tree / "nested" / "home"
        nested_home.mkdir(parents=True, mode=0o700)
        sibling = self.tree / "work"
        sibling.mkdir(mode=0o700)

        # User-owned ancestor of Path.home() (direct and multi-level) is refused,
        # while a sibling directory under the same parent remains allowed.
        for home_dir in (self.tree / "nested", nested_home):
            with (
                self.subTest(home_dir=home_dir),
                patch.object(Path, "home", return_value=home_dir),
            ):
                with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                    self.config(worktree=self.tree)
                self.config(worktree=sibling)

        # User-owned ancestor of pwd.getpwuid(uid).pw_dir is also refused.
        real_pw = pwd.getpwuid(os.getuid())
        fake_pw = SimpleNamespace(
            pw_name=real_pw.pw_name,
            pw_uid=real_pw.pw_uid,
            pw_gid=real_pw.pw_gid,
            pw_dir=str(nested_home),
        )
        with patch("shit.podman.pwd.getpwuid", return_value=fake_pw):
            with self.assertRaisesRegex(PodmanError, "^unsafe worktree$"):
                self.config(worktree=self.tree)
            self.config(worktree=sibling)

        # A symlinked HOME whose resolved path lies under the worktree is refused.
        with TemporaryDirectory() as outside:
            link_home = Path(outside) / "home-link"
            link_home.symlink_to(nested_home, target_is_directory=True)
            with (
                patch.object(Path, "home", return_value=link_home),
                self.assertRaisesRegex(PodmanError, "^unsafe worktree$"),
            ):
                self.config(worktree=self.tree)

        # A bind-mount style alias where an unrelated lexical path shares the
        # worktree inode with a HOME ancestor is refused via samestat.
        alias_root = Path("/nonexistent-alias-root")
        alias_home = alias_root / "user"
        tree_stat = self.tree.stat()
        real_path_stat = Path.stat

        def alias_stat(path_self, *args, **kwargs):
            if path_self == alias_root:
                return tree_stat
            return real_path_stat(path_self, *args, **kwargs)

        with (
            patch.object(Path, "home", return_value=alias_home),
            patch.object(Path, "stat", alias_stat),
            self.assertRaisesRegex(PodmanError, "^unsafe worktree$"),
        ):
            self.config(worktree=self.tree)

    def test_nested_mount_aliases_refused(self):
        alias_dir = self.tree / "alias"
        alias_dir.mkdir(mode=0o700)
        alias_ino = alias_dir.stat().st_ino
        real_fstat = podman.os.fstat

        # A nested directory whose inode matches a sensitive home directory is refused.
        with TemporaryDirectory() as fake_home_dir:
            fake_home = Path(fake_home_dir).resolve()
            ssh_dir = fake_home / ".ssh"
            ssh_dir.mkdir(mode=0o700)
            ssh_stat = ssh_dir.stat()

            def ssh_alias_fstat(fd):
                info = real_fstat(fd)
                if info.st_ino == alias_ino:
                    return ssh_stat
                return info

            with (
                patch.object(Path, "home", return_value=fake_home),
                patch("shit.podman.os.fstat", side_effect=ssh_alias_fstat),
                self.assertRaisesRegex(PodmanError, "^unsafe worktree$"),
            ):
                self.config(worktree=self.tree)

        # A nested directory on a different device (cross-filesystem mount) is refused.
        def other_dev_fstat(fd):
            info = real_fstat(fd)
            if info.st_ino == alias_ino:
                return SimpleNamespace(
                    st_mode=info.st_mode,
                    st_dev=info.st_dev + 1,
                    st_ino=info.st_ino,
                    st_uid=info.st_uid,
                    st_gid=info.st_gid,
                )
            return info

        with (
            patch("shit.podman.os.fstat", side_effect=other_dev_fstat),
            self.assertRaisesRegex(PodmanError, "^unsafe worktree$"),
        ):
            self.config(worktree=self.tree)

        # /proc/self/mountinfo rejects nested mounts (including escaped spaces),
        # sub-root mounts directly onto the worktree, and malformed/empty data.
        tree_str = str(self.tree)
        parent_str = str(self.tree.parent)
        benign = (
            f"20 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
            f"21 20 0:25 / {parent_str} rw - tmpfs tmpfs rw\n"
        ).encode()
        with (
            patch("shit.podman.sys.platform", "linux"),
            patch("shit.podman._read_mountinfo", return_value=benign),
        ):
            self.config(worktree=self.tree)

        for label, mountinfo in (
            (
                "nested-bind",
                benign
                + f"99 21 8:1 /home/user/.ssh {tree_str}/alias rw - ext4 /dev/sda1 rw\n".encode(),
            ),
            (
                "nested-escaped-space",
                benign
                + f"99 21 8:1 /home/user/.ssh {tree_str}/my\\040alias rw - ext4 /dev/sda1 rw\n".encode(),
            ),
            (
                "subroot-on-worktree",
                benign
                + f"99 21 8:1 /home/user/.ssh/sub {tree_str} rw - ext4 /dev/sda1 rw\n".encode(),
            ),
            ("empty", b""),
            ("malformed", b"bad line\n"),
        ):
            with (
                self.subTest(label=label),
                patch("shit.podman.sys.platform", "linux"),
                patch("shit.podman._read_mountinfo", return_value=mountinfo),
                self.assertRaisesRegex(PodmanError, "^unsafe worktree$"),
            ):
                self.config(worktree=self.tree)

        with (
            patch("shit.podman.sys.platform", "linux"),
            patch("shit.podman._read_mountinfo", side_effect=OSError("unreadable")),
            self.assertRaisesRegex(PodmanError, "^unsafe worktree$"),
        ):
            self.config(worktree=self.tree)

    def test_private_group_membership(self):
        user = SimpleNamespace(pw_gid=20, pw_uid=42, pw_name="worker")
        group = SimpleNamespace(gr_name="worker", gr_gid=20, gr_mem=[])
        files = {
            "/etc/nsswitch.conf": b"passwd: files\ngroup: files\n",
            "/etc/passwd": b"worker:x:42:20::/home/worker:/bin/sh\n",
            "/etc/group": b"worker:x:20:\n",
        }
        self.enterContext(
            patch("shit.trust._read_local", side_effect=lambda p: files[os.fspath(p)])
        )
        self.enterContext(patch("os.geteuid", return_value=42))
        self.enterContext(patch("shit.podman.sys.platform", "linux"))
        self.enterContext(patch("shit.podman.pwd.getpwuid", return_value=user))
        self.enterContext(patch("grp.getgrgid", return_value=group))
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
        users.return_value.append(
            SimpleNamespace(pw_gid=20, pw_uid=43, pw_name="other")
        )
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


def _inspect_bytes(
    tree: str | Path,
    *,
    workdir: str = "/work",
    tmpfs_mb: int = 256,
    extra: list[dict[str, str]] | None = None,
) -> bytes:
    mounts = [
        {"Type": "bind", "Source": str(tree), "Destination": workdir},
        *(extra or []),
    ]
    host_config = {
        "Tmpfs": {
            "/tmp": f"rw,noexec,nosuid,nodev,size={tmpfs_mb}m,rprivate,tmpcopyup"
        },
        "VolumesFrom": None,
    }
    return json.dumps([{"Mounts": mounts, "HostConfig": host_config}]).encode("utf-8")


def _cleanup_run(argv, **kwargs):
    rc = 1 if len(argv) >= 3 and argv[1:3] == ["container", "exists"] else 0
    return subprocess.CompletedProcess(argv, rc)


def _podman_verb(argv: list[str]) -> str:
    return argv[2] if len(argv) > 2 and argv[1] == DEFAULT_MOUNTS_FLAG else argv[1]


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
        self.remove.side_effect = _cleanup_run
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
            command = build_create_command(*args, **kwargs)
            tree.rename(parent / "original")
            tree.mkdir(mode=0o700)
            return command

        with patch.object(podman, "build_create_command", swap):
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
        self.popen.side_effect = [
            _FakeProc(0, INFO.encode()),
            _FakeProc(0, b"cid\n"),
            _FakeProc(0, _inspect_bytes(tree, tmpfs_mb=32)),
            run_proc,
        ]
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
        create_call = self.popen.call_args_list[1]
        start_call = self.popen.call_args_list[3]
        self.assertIs(create_call.kwargs["start_new_session"], True)
        self.assertIs(start_call.kwargs["start_new_session"], True)
        for arg in (
            "--default-mounts-file=/dev/null",
            "--cpus=0.5",
            "--network=pasta",
            "--memory=512m",
            "--pids-limit=64",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=32m",
            "--env-file",
        ):
            self.assertIn(arg, create_call.args[0])
        self.assertNotIn("private-value", self.err.getvalue())
        self.assert_removed(create_call, abnormal=True)
        self.assertNotIn("BUILD=one=two", create_call.args[0])
        self.assertFalse(
            Path(
                create_call.args[0][create_call.args[0].index("--env-file") + 1]
            ).exists()
        )

    def assert_removed(self, create_call, *, abnormal: bool = True):
        args = create_call.args[0]
        name = args[args.index("--name") + 1]
        expected_cmds = [
            *([[args[0], "kill", name]] if abnormal else []),
            [args[0], "rm", "-f", "-t", "0", name],
            [args[0], "container", "exists", name],
        ]
        actual_cmds = [call.args[0] for call in self.remove.call_args_list]
        self.assertEqual(actual_cmds, expected_cmds)
        for call in self.remove.call_args_list:
            self.assertEqual(call.kwargs["env"], create_call.kwargs["env"])
            self.assertTrue(0 < call.kwargs["timeout"] <= 10)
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
                self.popen.reset_mock()
                info_proc = _FakeProc(0, INFO.encode())
                create_proc = _FakeProc(0, b"cid\n")
                inspect_proc = _FakeProc(0, _inspect_bytes(tree))
                proc = _FakeProc()
                self.popen.side_effect = [info_proc, create_proc, inspect_proc, proc]
                self.remove.side_effect = failure
                self.assertEqual(podman_run.main(args), 124)
                create_call = self.popen.call_args_list[1]
                argv = create_call.args[0]
                name = argv[argv.index("--name") + 1]
                self.assertEqual(
                    cleanup.mock_calls,
                    [
                        unittest.mock.call.kill(info_proc),
                        unittest.mock.call.kill(create_proc),
                        unittest.mock.call.kill(inspect_proc),
                        unittest.mock.call.remove(
                            argv[0], name, create_call.kwargs["env"], abnormal=True
                        ),
                        unittest.mock.call.kill(proc),
                    ],
                )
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
            self.popen.reset_mock()
            self.remove.reset_mock()
            self.killpg.reset_mock()
            previous = signal.getsignal(sig) if sig else None
            paths = []

            def launch(argv, sig=sig, paths=paths, tree=tree, **kwargs):
                verb = _podman_verb(argv)
                if verb == "info":
                    return _FakeProc(0, INFO.encode())
                if verb == "create":
                    self.assertEqual(argv[1], DEFAULT_MOUNTS_FLAG)
                    self.assertNotIn("BUILD=a b=c", " ".join(argv))
                    path = Path(argv[argv.index("--env-file") + 1])
                    paths.append(path)
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                    self.assertEqual(path.read_bytes(), b"BUILD=a b=c\n")
                    return _FakeProc(0, b"cid\n")
                if verb == "inspect":
                    self.assertEqual(argv[1], DEFAULT_MOUNTS_FLAG)
                    # The env file is already removed once create finishes.
                    self.assertFalse(paths[0].exists())
                    return _FakeProc(0, _inspect_bytes(tree))
                self.assertEqual(argv[1], DEFAULT_MOUNTS_FLAG)
                self.assertEqual(verb, "start")
                proc = _FakeProc()
                proc.stderr = self.enterContext(TemporaryFile())
                if sig:
                    signal.raise_signal(sig)
                return proc

            self.popen.side_effect = launch
            self.assertEqual(podman_run.main(args), 128 + sig if sig else 0)
            self.assertFalse(paths[0].exists())
            create_call = self.popen.call_args_list[1]
            self.assert_removed(create_call, abnormal=bool(sig))
            if sig:
                self.assertEqual(signal.getsignal(sig), previous)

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
            self.popen.reset_mock()
            self.remove.reset_mock()
            self.killpg.reset_mock()
            proc = _FakeProc(0, b"x" * limit + (b"!" if excess == "stdout" else b""))
            proc.stderr = self.enterContext(TemporaryFile())
            proc.stderr.write(b"y" * limit + (b"!" if excess == "stderr" else b""))
            proc.stderr.seek(0)
            self.popen.side_effect = [
                _FakeProc(0, INFO.encode()),
                _FakeProc(0, b"cid\n"),
                _FakeProc(0, _inspect_bytes(tree)),
                proc,
            ]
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
            create_call = self.popen.call_args_list[1]
            start_call = self.popen.call_args_list[3]
            for key in ("stdout", "stderr"):
                self.assertEqual(start_call.kwargs[key], subprocess.PIPE)
            self.assertTrue(proc.stdout.closed and proc.stderr.closed)
            if excess:
                self.assert_removed(create_call, abnormal=True)
                self.assertIn("output exceeded size limit", stderr)
                self.assertNotIn("!", stdout + stderr)
                self.assertLessEqual(stdout.count("x"), limit)
                self.assertLessEqual(stderr.count("y"), limit)
            else:
                self.assert_removed(create_call, abnormal=False)
                self.assertEqual((stdout, stderr), ("x" * limit, "y" * limit))

    def test_run_propagates_exit_status(self):
        tree = self.enterContext(TemporaryDirectory())
        run_proc = _FakeProc(7)
        run_proc.stderr = self.enterContext(TemporaryFile())
        self.popen.side_effect = [
            _FakeProc(0, INFO.encode()),
            _FakeProc(0, b"cid\n"),
            _FakeProc(0, _inspect_bytes(tree)),
            run_proc,
        ]
        args = ["--image", IMAGE, "--worktree", tree, "--", "build", "--flag"]
        self.assertEqual(podman_run.main(args), 7)
        info, create, inspect_call, start = self.popen.call_args_list
        self.assertEqual(info.args[0][1], "info")
        self.assertEqual(
            create.args[0][:3], ["/usr/bin/podman", DEFAULT_MOUNTS_FLAG, "create"]
        )
        self.assertNotIn("--rm", create.args[0])
        self.assertEqual(create.args[0][-4:], ["--", IMAGE, "build", "--flag"])
        name = create.args[0][create.args[0].index("--name") + 1]
        self.assertEqual(
            inspect_call.args[0],
            [
                "/usr/bin/podman",
                DEFAULT_MOUNTS_FLAG,
                "inspect",
                "--format",
                "json",
                name,
            ],
        )
        self.assertEqual(
            start.args[0],
            ["/usr/bin/podman", DEFAULT_MOUNTS_FLAG, "start", "--attach", name],
        )
        self.assertGreater(run_proc.last_timeout, 0)
        self.assert_removed(create, abnormal=False)
        for call in (info, create, inspect_call, start):
            self.assertIs(call.kwargs["shell"], False)
            self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)
            self.assertIs(call.kwargs["start_new_session"], True)
            self.assertLessEqual(
                set(call.kwargs["env"]), {"PATH", "HOME", "XDG_RUNTIME_DIR"}
            )

    def test_run_shares_single_deadline_across_phases(self):
        tree = self.enterContext(TemporaryDirectory())
        base_args = [
            "--image",
            IMAGE,
            "--worktree",
            tree,
            "--timeout",
            "5",
            "--",
            "build",
        ]

        # Case 1: create (3s) + inspect (2s) exhausts the 5s budget before start launches.
        now = 0.0
        create_proc = _FakeProc(0, b"cid\n")
        inspect_proc = _FakeProc(0, _inspect_bytes(tree))
        self.popen.side_effect = [
            _FakeProc(0, INFO.encode()),
            create_proc,
            inspect_proc,
        ]
        real_wait = self.wait_unreaped._mock_wraps

        def advance_until_start(proc, timeout):
            nonlocal now
            if proc is create_proc:
                now += 3.0
            elif proc is inspect_proc:
                now += 2.0
            return real_wait(proc, timeout)

        with patch.object(podman_run, "time") as clock:
            clock.monotonic.side_effect = lambda: now
            self.wait_unreaped.side_effect = advance_until_start
            self.assertEqual(podman_run.main(base_args), 124)
        self.assertEqual(
            [_podman_verb(c.args[0]) for c in self.popen.call_args_list],
            ["info", "create", "inspect"],
        )
        self.assert_removed(self.popen.call_args_list[1], abnormal=True)

        # Case 2: create (2.5s) + inspect (1.5s) leaves 1.0s for start before timeout.
        self.popen.reset_mock()
        self.remove.reset_mock()
        self.killpg.reset_mock()
        now = 10.0
        create_proc = _FakeProc(0, b"cid\n")
        inspect_proc = _FakeProc(0, _inspect_bytes(tree))
        start_proc = _FakeProc(0, b"")
        start_proc.stderr = self.enterContext(TemporaryFile())
        self.popen.side_effect = [
            _FakeProc(0, INFO.encode()),
            create_proc,
            inspect_proc,
            start_proc,
        ]

        def advance_across_all(proc, timeout):
            nonlocal now
            if proc is create_proc:
                now += 2.5
                return real_wait(proc, timeout)
            if proc is inspect_proc:
                now += 1.5
                return real_wait(proc, timeout)
            if proc is start_proc:
                now += 1.0
                raise TimeoutError
            return real_wait(proc, timeout)

        with patch.object(podman_run, "time") as clock:
            clock.monotonic.side_effect = lambda: now
            self.wait_unreaped.side_effect = advance_across_all
            self.assertEqual(podman_run.main(base_args), 124)
        self.assertEqual(now, 15.0)
        self.assertEqual(
            [_podman_verb(c.args[0]) for c in self.popen.call_args_list],
            ["info", "create", "inspect", "start"],
        )
        self.assert_removed(self.popen.call_args_list[1], abnormal=True)

        # Case 3: create consumes full 5s budget; inspect and start never launch.
        self.popen.reset_mock()
        self.remove.reset_mock()
        self.killpg.reset_mock()
        now = 20.0
        create_proc = _FakeProc(0, b"cid\n")
        self.popen.side_effect = [_FakeProc(0, INFO.encode()), create_proc]

        def exhaust_in_create(proc, timeout):
            nonlocal now
            if proc is create_proc:
                now += 5.0
            return real_wait(proc, timeout)

        with patch.object(podman_run, "time") as clock:
            clock.monotonic.side_effect = lambda: now
            self.wait_unreaped.side_effect = exhaust_in_create
            self.assertEqual(podman_run.main(base_args), 124)
        self.assertEqual(
            [_podman_verb(c.args[0]) for c in self.popen.call_args_list],
            ["info", "create"],
        )
        self.assert_removed(self.popen.call_args_list[1], abnormal=True)

        # Case 4: long run timeout still caps a stalled inspect at 30s.
        self.popen.reset_mock()
        self.remove.reset_mock()
        self.killpg.reset_mock()
        now = 100.0
        create_proc = _FakeProc(0, b"cid\n")
        inspect_proc = _FakeProc(0, b"")
        self.popen.side_effect = [
            _FakeProc(0, INFO.encode()),
            create_proc,
            inspect_proc,
        ]

        def stall_inspect(proc, timeout):
            nonlocal now
            if proc is inspect_proc:
                now += 31.0
                raise TimeoutError
            return real_wait(proc, timeout)

        long_args = [
            "--image",
            IMAGE,
            "--worktree",
            tree,
            "--timeout",
            "60",
            "--",
            "build",
        ]
        with patch.object(podman_run, "time") as clock:
            clock.monotonic.side_effect = lambda: now
            self.wait_unreaped.side_effect = stall_inspect
            self.assertEqual(podman_run.main(long_args), 124)
        self.assertEqual(
            [_podman_verb(c.args[0]) for c in self.popen.call_args_list],
            ["info", "create", "inspect"],
        )
        self.assert_removed(self.popen.call_args_list[1], abnormal=True)

    def test_run_refuses_injected_mount_before_start_and_cleans_up(self):
        tree = self.enterContext(TemporaryDirectory())
        extra = [{"Type": "bind", "Source": "/etc", "Destination": "/host-etc"}]
        self.popen.side_effect = [
            _FakeProc(0, INFO.encode()),
            _FakeProc(0, b"cid\n"),
            _FakeProc(0, _inspect_bytes(tree, extra=extra)),
        ]
        args = ["--image", IMAGE, "--worktree", tree, "--", "build"]
        self.assertEqual(podman_run.main(args), 2)
        verbs = [_podman_verb(call.args[0]) for call in self.popen.call_args_list]
        self.assertEqual(verbs, ["info", "create", "inspect"])
        self.assertIn("unexpected container mount", self.err.getvalue())
        self.assert_removed(self.popen.call_args_list[1], abnormal=True)

    def test_run_rescans_worktree_before_start_after_inspect(self):
        parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        tree = parent / "checkout"
        tree.mkdir(mode=0o700)
        outside = parent / "secret"
        outside.write_text("sensitive", encoding="utf-8")

        def launch(argv, **kwargs):
            verb = _podman_verb(argv)
            if verb == "info":
                return _FakeProc(0, INFO.encode())
            if verb == "create":
                return _FakeProc(0, b"cid\n")
            if verb == "inspect":
                # Plant an external hardlink inside the worktree after create's scan.
                (tree / "alias").hardlink_to(outside)
                return _FakeProc(0, _inspect_bytes(tree))
            raise AssertionError(f"unexpected verb after tampered worktree: {verb}")

        self.popen.side_effect = launch
        args = ["--image", IMAGE, "--worktree", str(tree), "--", "build"]
        self.assertEqual(podman_run.main(args), 2)
        verbs = [_podman_verb(call.args[0]) for call in self.popen.call_args_list]
        self.assertEqual(verbs, ["info", "create", "inspect"])
        self.assertIn("unsafe worktree", self.err.getvalue())
        self.assert_removed(self.popen.call_args_list[1], abnormal=True)

    def test_run_cleans_up_on_nonzero_create_or_inspect_failure(self):
        tree = self.enterContext(TemporaryDirectory())
        args = ["--image", IMAGE, "--worktree", tree, "--", "build"]
        for label, procs, expected_verbs in (
            (
                "create-fail",
                [_FakeProc(0, INFO.encode()), _FakeProc(1, b"")],
                ["info", "create"],
            ),
            (
                "inspect-fail",
                [
                    _FakeProc(0, INFO.encode()),
                    _FakeProc(0, b"cid\n"),
                    _FakeProc(1, b""),
                ],
                ["info", "create", "inspect"],
            ),
            (
                "inspect-malformed",
                [
                    _FakeProc(0, INFO.encode()),
                    _FakeProc(0, b"cid\n"),
                    _FakeProc(0, b"not json"),
                ],
                ["info", "create", "inspect"],
            ),
        ):
            with self.subTest(label=label):
                self.popen.reset_mock()
                self.remove.reset_mock()
                self.popen.side_effect = procs
                self.assertEqual(podman_run.main(args), 2)
                self.assertEqual(
                    [_podman_verb(call.args[0]) for call in self.popen.call_args_list],
                    expected_verbs,
                )
                self.assert_removed(self.popen.call_args_list[1], abnormal=True)

    def test_unverified_cleanup_fails_closed_while_gone_container_succeeds(self):
        tree = self.enterContext(TemporaryDirectory())
        args = ["--image", IMAGE, "--worktree", tree, "--", "build"]

        # Normal exit when `container exists` reports still present (0) or engine error (125).
        for exists_rc in (0, 125):
            with self.subTest(exists_rc=exists_rc):
                self.popen.reset_mock()
                self.remove.reset_mock()
                run_proc = _FakeProc(0)
                run_proc.stderr = self.enterContext(TemporaryFile())
                self.popen.side_effect = [
                    _FakeProc(0, INFO.encode()),
                    _FakeProc(0, b"cid\n"),
                    _FakeProc(0, _inspect_bytes(tree)),
                    run_proc,
                ]
                self.remove.side_effect = lambda argv, rc=exists_rc, **kw: (
                    subprocess.CompletedProcess(
                        argv, rc if argv[1:3] == ["container", "exists"] else 0
                    )
                )
                self.assertEqual(podman_run.main(args), 2)
                self.assertIn("could not verify container cleanup", self.err.getvalue())

        # `rm` returns 1, but `container exists` confirms container is gone (rc=1).
        self.popen.reset_mock()
        self.remove.reset_mock()
        run_proc = _FakeProc(0)
        run_proc.stderr = self.enterContext(TemporaryFile())
        self.popen.side_effect = [
            _FakeProc(0, INFO.encode()),
            _FakeProc(0, b"cid\n"),
            _FakeProc(0, _inspect_bytes(tree)),
            run_proc,
        ]
        self.remove.side_effect = lambda argv, **kw: subprocess.CompletedProcess(
            argv, 1
        )
        self.assertEqual(podman_run.main(args), 0)

    def test_shebang_uses_absolute_isolated_python(self):
        script = Path(podman_run.__file__).read_text(encoding="utf-8")
        first_line = script.splitlines()[0]
        self.assertEqual(first_line, "#!/usr/bin/python3 -I")
        self.assertNotIn("/usr/bin/env", first_line)
        self.assertIn(
            "/usr/bin/python3 -I scripts/podman_run.py", podman_run._ISOLATION_ERROR
        )
