"""Offline doctor preflight, including fixed-output failures."""

import contextlib
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import make_git_dir

from shit import cli
from shit import doctor_preflight as preflight

SECRET = "SYNTHETIC_PRIVATE_MARKER"
HELPER = "!/usr/bin/gh auth git-credential"


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix=SECRET)))
        self.enterContext(
            mock.patch.dict(os.environ, {"HOME": str(self.home)}, clear=True)
        )
        make_git_dir(self.home / ".git")
        self.enterContext(contextlib.chdir(self.home))
        self.system = self.home / "system"
        self.enterContext(mock.patch.object(preflight, "_SYSTEM_CONFIG", self.system))
        self.config = self.home / ".gitconfig"
        self.hook = self.home / SECRET
        self.hook.write_bytes(b"never execute this file")
        self.hook.chmod(0o700)

    def doctor(self, *args, code=8):
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            status = cli.main(["doctor", *map(str, args)])
        output = out.getvalue() + err.getvalue()
        self.assertNotIn(SECRET, output)
        self.assertNotIn(str(self.home), output)
        self.assertEqual(status, code, output)
        return output

    def test_injected_git_settings(self):
        self.config.write_text(
            '[credential "https://example.org"]\n helper =\n helper = ' + HELPER + "\n"
        )
        for key in (
            "include.path",
            "IncludeIf.gitdir:" + SECRET + ".PATH",
            "credential.helper",
            "credential.https://example.org.helper",
        ):
            with (
                self.subTest(key=key),
                mock.patch.dict(
                    os.environ,
                    {
                        "GIT_CONFIG_COUNT": "1",
                        "GIT_CONFIG_KEY_0": key,
                        "GIT_CONFIG_VALUE_0": SECRET,
                    },
                ),
            ):
                output = self.doctor()
                self.assertIn("WARN: git preflight", output)
                self.assertNotIn("git preflight: ok", output)
        for env in (
            {"GIT_CONFIG_PARAMETERS": SECRET},
            {"GIT_CONFIG_PARAMETERS": ""},
            {"GIT_CONFIG_COUNT": "1"},
            {"GIT_CONFIG_COUNT": "999999"},
            {"GIT_CONFIG_COUNT": "-1"},
        ):
            with self.subTest(env=env), mock.patch.dict(os.environ, env):
                self.assertIn("WARN: git preflight", self.doctor())
        with mock.patch.dict(
            os.environ,
            {
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "credential.helper",
                "GIT_CONFIG_VALUE_0": HELPER,
            },
        ):
            self.assertIn("git preflight: ok", self.doctor(code=0))

    def test_file_helpers(self):
        for data in (
            "[credential]\n helper = " + SECRET + "\n helper = " + HELPER,
            '[CREDENTIAL "https://example.org"]\n HELPER = ' + SECRET,
            "[credential.example]\n helper = " + SECRET,
            "[include]\n path = " + SECRET,
            '[includeIf "gitdir:x"]\n path = ' + SECRET,
            "[credential] helper = " + SECRET,
            "[credential]\n helper = " + HELPER + "\\\n" + SECRET,
            SECRET * 4096,
        ):
            with self.subTest(data=data[:20]):
                self.config.write_text(data)
                self.assertIn("WARN: git preflight", self.doctor())

    def test_additional_sources(self):
        xdg = self.home / ".config" / "git"
        xdg.mkdir(parents=True)
        config = xdg / "config"
        config.write_text("[credential]\n helper = " + SECRET)
        self.doctor()
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": "/dev/null"}):
            self.doctor(code=0)
            for source in ("GIT_CONFIG", "GIT_CONFIG_SYSTEM"):
                with (
                    self.subTest(source=source),
                    mock.patch.dict(os.environ, {source: str(config)}),
                ):
                    self.doctor()

    def test_implicit_system_config(self):
        self.system.write_text(f"[credential]\n helper = {SECRET}\n")
        self.assertIn("WARN: git preflight", self.doctor())
        with mock.patch.dict(os.environ, {"GIT_CONFIG_NOSYSTEM": "0"}):
            self.assertIn("WARN: git preflight", self.doctor())
        for env in ({"GIT_CONFIG_NOSYSTEM": "1"}, {"GIT_CONFIG_SYSTEM": "/dev/null"}):
            with self.subTest(env=env), mock.patch.dict(os.environ, env):
                self.assertIn("git preflight: ok", self.doctor(code=0))
        self.system.write_text(f"[credential]\n helper = {HELPER}\n")
        self.assertIn("git preflight: ok", self.doctor(code=0))

    def test_repository_config_from_subdirectory(self):
        config = self.home / ".git" / "config"
        nested = self.home / "nested"
        nested.mkdir()
        with contextlib.chdir(nested):
            config.write_text(f"[credential]\n helper = {SECRET}\n")
            self.assertIn("WARN: git preflight", self.doctor())
            config.write_text(f"[credential]\n helper = {HELPER}\n")
            self.assertIn("git preflight: ok", self.doctor(code=0))

    def _linked_worktree(self):
        marker = self.home / ".git"
        common = self.home / "common"
        marker.rename(common)
        gitdir = common / "worktrees" / "branch"
        gitdir.mkdir(parents=True)
        (gitdir / "HEAD").write_text("ref: refs/heads/branch\n")
        (gitdir / "gitdir").write_text(f"{marker}\n")
        (gitdir / "commondir").write_text("../..\n")
        marker.write_text("gitdir: common/worktrees/branch\n")
        return marker, common, gitdir

    def test_linked_worktree_relative_paths(self):
        marker, common, gitdir = self._linked_worktree()
        config = common / "config"
        config.write_text(f"[credential]\n helper = {SECRET}\n")
        self.assertIn("WARN: git preflight", self.doctor())
        config.write_text(f"[credential]\n helper = {HELPER}\n")
        self.assertIn("git preflight: ok", self.doctor(code=0))
        for path in (marker, gitdir / "commondir"):
            with self.subTest(source=path.name):
                target = path.with_suffix(".target")
                path.rename(target)
                path.symlink_to(target)
                try:
                    self.assertIn("WARN: git preflight", self.doctor())
                finally:
                    target.replace(path)

    def test_main_worktree_config(self):
        gitdir = self.home / ".git"
        self._check_worktree_config(gitdir, gitdir)

    def test_linked_worktree_config(self):
        _, common, gitdir = self._linked_worktree()
        self._check_worktree_config(common, gitdir)

    def _check_worktree_config(self, common, gitdir):
        config = common / "config"
        config.write_text("[extensions]\n worktreeConfig = true\n")
        local = gitdir / "config.worktree"
        for kind, data in (
            ("missing", None),
            ("helper", f"[credential]\n helper = {SECRET}\n"),
            ("include", f"[include]\n path = {SECRET}\n"),
        ):
            with self.subTest(kind=kind):
                if data is not None:
                    local.write_text(data)
                self.assertIn("WARN: git preflight", self.doctor())

        local.write_text(f"[credential]\n helper = {HELPER}\n")
        self.assertIn("git preflight: ok", self.doctor(code=0))

        # Exercise permission failure even when the test runner is root.
        original_open = os.open

        def deny_worktree(path, *args, **kwargs):
            if Path(path).name == local.name:
                raise PermissionError(str(local))
            return original_open(path, *args, **kwargs)

        with mock.patch.object(os, "open", side_effect=deny_worktree):
            self.assertIn("WARN: git preflight", self.doctor())

        local.rename(self.config)
        local.symlink_to(self.config)
        self.assertIn("WARN: git preflight", self.doctor())
        local.unlink()
        config.write_text("[core]\n bare = false\n")
        local.write_text(f"[credential]\n helper = {SECRET}\n")
        self.assertIn("WARN: git preflight", self.doctor())

    def test_unsafe_implicit_configs(self):
        self.config.write_text(f"[credential]\n helper = {HELPER}\n")
        for path in (self.system, self.home / ".git" / "config"):
            with self.subTest(source=path.name, kind="symlink"):
                path.symlink_to(self.config)
                self.assertIn("WARN: git preflight", self.doctor())
            path.unlink()
            with self.subTest(source=path.name, kind="oversized"):
                path.write_bytes(b"#" * 65537)
                self.assertIn("WARN: git preflight", self.doctor())
            path.unlink()

    def test_hook_ownership(self):
        fields = list(self.hook.stat())
        fields[4] = os.geteuid() + 1
        self.assertFalse(preflight._trusted(os.stat_result(fields)))

    def test_configured_git_policy(self):
        git = self.home / "custom"
        policy = self.home / "policy.toml"
        custom = "!/opt/example/bin/helper " + SECRET
        policy.write_text(f'[clone_guard]\nallowed_credential_helpers = ["{custom}"]\n')
        git.write_text(f'[credential]\n helper = "{custom}"\n')
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(git)}):
            self.doctor()
            self.doctor("--clone-guard-config", policy, code=0)
            git.unlink()
            self.doctor()
        self.config.symlink_to(policy)
        self.doctor()

    def test_hook_chain(self):
        # Model trusted system ancestors even under a remapped sandbox and /tmp.
        original = os.fstat

        def mapped(fd):
            st = original(fd)
            if stat.S_ISDIR(st.st_mode) and not os.path.samestat(st, self.home.stat()):
                fields = list(st)
                fields[0] &= ~0o022
                fields[4] = 0
                return os.stat_result(fields)
            return st

        system = self.enterContext(mock.patch.object(preflight, "os", wraps=os))
        system.fstat = mapped
        system.sep = os.sep
        args = ("--hook-binary", self.hook)
        self.assertIn("hook binaries: ok", self.doctor(*args, code=0))
        self.doctor(*args, "--hook-binary", self.home / "missing")
        self.doctor("--hook-binary", self.home)
        link = self.home / "link"
        link.symlink_to(self.hook)
        self.doctor("--hook-binary", link)
        link.unlink()
        link.symlink_to(self.home)
        self.doctor("--hook-binary", link / SECRET)
        for mode in (0o600, 0o702, 0o4700):
            self.hook.chmod(mode)
            self.doctor(*args)
        self.hook.chmod(0o700)
        self.home.chmod(0o702)
        self.doctor(*args)
        self.home.chmod(0o770)
        with mock.patch.object(preflight, "_private_group", return_value=False):
            self.doctor(*args)
        with mock.patch.object(preflight, "_private_group", return_value=True):
            self.doctor(*args, code=0)

    def test_wrapper_guard(self):
        from shit import failclosed

        wrapper = failclosed.validate_config(
            {"guard": [str(self.home / "missing"), SECRET]}
        )
        with mock.patch.object(failclosed, "load_config", return_value=wrapper) as load:
            self.assertIn(
                "FAIL: hook binaries", self.doctor("--user-failclosed-config", SECRET)
            )
            load.assert_called_once_with(SECRET, allow_user_owned=True)
        self.doctor("--failclosed-config", SECRET)
        self.doctor("--hooks-e2e", "--hook-binary", SECRET, code=2)

    def test_checks_all_hooks_after_failure(self):
        first = str(self.home / "missing")
        second = str(self.hook)
        with mock.patch.object(
            preflight, "_check_hook", wraps=preflight._check_hook
        ) as check:
            output = self.doctor("--hook-binary", first, "--hook-binary", second)
        self.assertEqual(check.call_count, 2)
        self.assertEqual(check.call_args_list, [mock.call(first), mock.call(second)])
        self.assertEqual(
            output.count("FAIL: hook binaries missing, unsafe or unverifiable"), 1
        )
