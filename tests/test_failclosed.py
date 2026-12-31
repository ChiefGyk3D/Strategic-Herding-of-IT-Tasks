# SPDX-License-Identifier: Apache-2.0
"""Tests for shit/failclosed.py and scripts/failclosed_run.py (#343).

Covers strict TOML/JSON config validation, ancestor-symlink refusal, pure verdict
judging and formatting, install-time --deny-protocol binding, live subprocess
fail-closed behavior for built-in and custom clients, and all process-group,
signal, partial-write, pre-import, and delivery-verification hardening paths.
"""

from __future__ import annotations

import ast
import errno
import importlib.util
import json
import os
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)

from shit import failclosed

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "failclosed_run.py"
EVENT = json.dumps(
    {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
    }
)
EXPLICIT_ALLOW = json.dumps(
    {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
        }
    }
)
EXPLICIT_ALLOW_BYTES = EXPLICIT_ALLOW.encode("utf-8")


def _load_runner() -> Any:
    spec = importlib.util.spec_from_file_location("failclosed_run_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RUNNER = _load_runner()


def _wait_pid_dead(
    pid: int, timeout: float = 3.0, *, allow_zombie: bool = False
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        if allow_zombie:
            stat_path = Path(f"/proc/{pid}/stat")
            try:
                stat_text = stat_path.read_text(encoding="utf-8", errors="replace")
            except FileNotFoundError:
                return
            rparen = stat_text.rfind(")")
            if rparen != -1 and stat_text[rparen + 2 : rparen + 3] == "Z":
                return
        time.sleep(0.05)
    raise AssertionError(f"process {pid} is still alive after {timeout}s")


def _capture_main_fds(argv: list[str]) -> tuple[int, str, str]:
    """Run RUNNER.main(argv) while capturing raw fd 1 and fd 2."""
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    saved_out = os.dup(1)
    saved_err = os.dup(2)
    try:
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(out_w, 1)
        os.dup2(err_w, 2)
        os.close(out_w)
        os.close(err_w)
        out_w = err_w = -1
        code = RUNNER.main(argv)
    finally:
        os.dup2(saved_out, 1)
        os.dup2(saved_err, 2)
        os.close(saved_out)
        os.close(saved_err)
        if out_w != -1:
            os.close(out_w)
        if err_w != -1:
            os.close(err_w)
    with os.fdopen(out_r, "rb") as fh_out, os.fdopen(err_r, "rb") as fh_err:
        return (
            code,
            fh_out.read().decode("utf-8", "replace"),
            fh_err.read().decode("utf-8", "replace"),
        )


class ConfigValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(os.path.realpath(self._tmp.name))

    def test_valid_toml_config_loads_custom_and_overrides_builtin(self) -> None:
        cfg_file = self.tmp / "wrapper.toml"
        cfg_file.write_text(
            textwrap.dedent(
                """
                schema_version = 1
                default_timeout = 12.5
                silent_allow = true
                guard = ["/usr/bin/env", "true"]

                [clients.internal_cli]
                deny_exit = 0
                deny_format = "claude_json"
                allow_format = "passthrough"
                default_timeout = 8.0
                timeout_ceiling = 90
                silent_allow = false

                [clients.codex]
                deny_exit = 2
                deny_format = "stderr"
                allow_format = "passthrough"
                default_timeout = 20
                timeout_ceiling = 120
                silent_allow = true

                [clients.antigravity]
                deny_exit = 0
                deny_format = "antigravity_json"
                allow_format = "antigravity_json"
                default_timeout = 8
                timeout_ceiling = 60
                silent_allow = true
                """
            ),
            encoding="utf-8",
        )
        cfg_file.chmod(0o600)
        cfg = failclosed.load_config(cfg_file, allow_user_owned=True)
        self.assertEqual(cfg.default_timeout, 12.5)
        self.assertTrue(cfg.silent_allow)
        self.assertEqual(cfg.guard, ("/usr/bin/env", "true"))
        self.assertIn("antigravity", cfg.clients)
        self.assertEqual(cfg.clients["codex"].default_timeout, 20.0)
        self.assertEqual(cfg.clients["codex"].timeout_ceiling, 120.0)
        self.assertIs(cfg.clients["codex"].silent_allow, True)
        self.assertEqual(cfg.clients["antigravity"].default_timeout, 8.0)
        self.assertEqual(cfg.clients["antigravity"].timeout_ceiling, 60.0)
        self.assertIs(cfg.clients["antigravity"].silent_allow, True)
        custom = cfg.clients["internal_cli"]
        self.assertEqual(custom.deny_exit, 0)
        self.assertEqual(custom.deny_format, "claude_json")
        self.assertEqual(custom.allow_format, "passthrough")
        self.assertEqual(custom.default_timeout, 8.0)
        self.assertEqual(custom.timeout_ceiling, 90.0)
        self.assertIs(custom.silent_allow, False)

    def test_valid_json_config_loads(self) -> None:
        cfg_file = self.tmp / "wrapper.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "clients": {
                        "custom_stderr": {
                            "deny_exit": 3,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "default_timeout": 15,
                            "timeout_ceiling": 45,
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        cfg_file.chmod(0o600)
        cfg = failclosed.load_config(cfg_file, allow_user_owned=True)
        self.assertIsNone(cfg.default_timeout)
        self.assertEqual(cfg.clients["custom_stderr"].deny_exit, 3)
        self.assertEqual(cfg.clients["custom_stderr"].default_timeout, 15.0)

    def test_unknown_keys_and_bad_values_are_rejected(self) -> None:
        bad_configs: list[tuple[str, dict[str, Any]]] = [
            ("unknown_top_key", {"extra": 1}),
            ("bad_schema_version_int", {"schema_version": 2}),
            ("bad_schema_version_bool", {"schema_version": True}),
            ("bad_default_timeout_zero", {"default_timeout": 0}),
            ("bad_default_timeout_bool", {"default_timeout": True}),
            ("bad_default_timeout_huge", {"default_timeout": 99999}),
            ("bad_silent_allow", {"silent_allow": "yes"}),
            ("empty_guard", {"guard": []}),
            ("empty_guard_exe", {"guard": [""]}),
            ("guard_nul", {"guard": ["/usr/bin/python3", "a\x00b"]}),
            ("guard_non_str", {"guard": [123]}),
            ("pass_env_not_list", {"pass_env": "FOO"}),
            ("pass_env_ld_preload", {"pass_env": ["LD_PRELOAD"]}),
            ("pass_env_dyld", {"pass_env": ["DYLD_INSERT_LIBRARIES"]}),
            ("pass_env_pythonpath", {"pass_env": ["PYTHONPATH"]}),
            ("pass_env_python_lower", {"pass_env": ["pythonhome"]}),
            ("pass_env_invalid_chars", {"pass_env": ["BAD-NAME"]}),
            ("pass_env_equals", {"pass_env": ["A=B"]}),
            ("pass_env_duplicate", {"pass_env": ["FOO", "FOO"]}),
            (
                "bad_client_name_upper",
                {
                    "clients": {
                        "Codex": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 10,
                        }
                    }
                },
            ),
            (
                "bad_client_name_traversal",
                {
                    "clients": {
                        "../bad": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 10,
                        }
                    }
                },
            ),
            (
                "unknown_client_key",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 10,
                            "extra": 1,
                        }
                    }
                },
            ),
            (
                "missing_client_key",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                        }
                    }
                },
            ),
            (
                "bad_deny_exit_neg",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": -1,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 10,
                        }
                    }
                },
            ),
            (
                "bad_deny_exit_over",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 256,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 10,
                        }
                    }
                },
            ),
            (
                "bad_deny_exit_bool",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": True,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 10,
                        }
                    }
                },
            ),
            (
                "stderr_with_exit_zero",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 0,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 10,
                        }
                    }
                },
            ),
            (
                "bad_deny_format",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 2,
                            "deny_format": "xml",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 10,
                        }
                    }
                },
            ),
            (
                "bad_allow_format",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "claude_json",
                            "timeout_ceiling": 10,
                        }
                    }
                },
            ),
            (
                "bad_timeout_ceiling_zero",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 0,
                        }
                    }
                },
            ),
            (
                "bad_timeout_ceiling_bool",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": True,
                        }
                    }
                },
            ),
            (
                "bad_timeout_ceiling_huge",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 9999,
                        }
                    }
                },
            ),
            (
                "client_default_timeout_over_ceiling",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "default_timeout": 15,
                            "timeout_ceiling": 10,
                        }
                    }
                },
            ),
            (
                "bad_client_silent_allow",
                {
                    "clients": {
                        "c1": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 10,
                            "silent_allow": 1,
                        }
                    }
                },
            ),
            (
                "builtin_codex_override_deny_exit",
                {
                    "clients": {
                        "codex": {
                            "deny_exit": 3,
                            "deny_format": "stderr",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 60,
                        }
                    }
                },
            ),
            (
                "builtin_codex_override_deny_format",
                {
                    "clients": {
                        "codex": {
                            "deny_exit": 0,
                            "deny_format": "claude_json",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 60,
                        }
                    }
                },
            ),
            (
                "builtin_codex_override_allow_format",
                {
                    "clients": {
                        "codex": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "antigravity_json",
                            "timeout_ceiling": 60,
                        }
                    }
                },
            ),
            (
                "builtin_antigravity_override_deny_exit",
                {
                    "clients": {
                        "antigravity": {
                            "deny_exit": 2,
                            "deny_format": "antigravity_json",
                            "allow_format": "antigravity_json",
                            "timeout_ceiling": 60,
                        }
                    }
                },
            ),
            (
                "builtin_antigravity_override_deny_format",
                {
                    "clients": {
                        "antigravity": {
                            "deny_exit": 2,
                            "deny_format": "stderr",
                            "allow_format": "antigravity_json",
                            "timeout_ceiling": 60,
                        }
                    }
                },
            ),
            (
                "builtin_antigravity_override_allow_format",
                {
                    "clients": {
                        "antigravity": {
                            "deny_exit": 0,
                            "deny_format": "antigravity_json",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 60,
                        }
                    }
                },
            ),
        ]
        for label, payload in bad_configs:
            with self.subTest(label=label), self.assertRaises(failclosed.Denied):
                failclosed.validate_config(payload)

    def test_toml_and_json_hostile_inputs_rejected(self) -> None:
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_config_bytes(b"default_timeout = nan\n", "toml")
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_config_bytes(b"default_timeout = inf\n", "toml")
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_config_bytes(
                b'{"default_timeout": 1, "default_timeout": 2}', "json"
            )
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_config_bytes(b'{"default_timeout": NaN}', "json")
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_config_bytes(b'{"a": ' * 40 + b"1" + b"}" * 40, "json")
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_config_bytes(
                b"x" * (failclosed.MAX_CONFIG_BYTES + 1), "toml"
            )
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_config_bytes(b"\xff\xfe", "toml")

    def test_system_policy_requires_root_ownership_throughout(self) -> None:
        path = self.tmp / "guard.json"
        path.write_text("{}")
        original = os.fstat

        def ownership(fd: int) -> os.stat_result:
            info = original(fd)
            fields = list(info)
            fields[4] = 1 if foreign and os.path.samestat(info, foreign) else 0
            fields[0] &= ~0o022
            return os.stat_result(fields)

        with mock.patch("os.fstat", ownership):
            foreign = None
            self.assertEqual(failclosed.read_config_bytes(path), (b"{}", "json"))
            for target in (path, self.tmp, self.tmp.parent):
                foreign = target.stat()
                with (
                    self.subTest(target=target.name),
                    self.assertRaises(failclosed.Denied),
                ):
                    failclosed.read_config_bytes(path)

    def test_private_policy_requires_opt_in_and_no_checkout_ancestor(self) -> None:
        directory = self.tmp / "settings"
        directory.mkdir(mode=0o700)
        path = directory / "guard.json"
        path.write_text("{}")
        path.chmod(0o600)
        with self.assertRaises(failclosed.Denied):
            failclosed.read_config_bytes(path)
        self.assertEqual(
            failclosed.read_config_bytes(path, allow_user_owned=True), (b"{}", "json")
        )
        marker = self.tmp / ".git"
        for kind in ("directory", "file", "symlink"):
            if kind == "directory":
                marker.mkdir()
            elif kind == "file":
                marker.write_text("gitdir: elsewhere")
            else:
                marker.symlink_to("missing")
            with self.subTest(kind=kind), self.assertRaises(failclosed.Denied):
                failclosed.read_config_bytes(path, allow_user_owned=True)
            if kind == "directory":
                marker.rmdir()
            else:
                marker.unlink()

    def test_config_trust_chain(self) -> None:
        parent = self.tmp / "repo"
        directory = parent / "settings"
        parent.mkdir(mode=0o700)
        directory.mkdir(mode=0o700)
        path = directory / "guard.json"
        path.write_text('{"silent_allow":true,"guard":["/bin/true"]}')
        path.chmod(0o600)
        self.assertTrue(
            failclosed.load_config(path, allow_user_owned=True).silent_allow
        )
        for target in (path, directory):
            original = target.stat().st_mode & 0o777
            for bit in (0o020, 0o002, 0o004):
                with self.subTest(target=target.name, bit=bit):
                    target.chmod(original | bit)
                    try:
                        with self.assertRaises(failclosed.Denied):
                            failclosed.load_config(path, allow_user_owned=True)
                    finally:
                        target.chmod(original)
        parent.chmod(0o775)
        with (
            mock.patch("shit.trust.private_group", return_value=False),
            self.assertRaises(failclosed.Denied),
        ):
            failclosed.load_config(path, allow_user_owned=True)
        with mock.patch("shit.trust.private_group", return_value=True):
            self.assertTrue(
                failclosed.load_config(path, allow_user_owned=True).silent_allow
            )
            for mode in (0o702, 0o777):
                parent.chmod(mode)
                with self.subTest(mode=oct(mode)), self.assertRaises(failclosed.Denied):
                    failclosed.load_config(path, allow_user_owned=True)
        parent.chmod(0o700)
        real_fstat = os.fstat

        def foreign_owner(fd: int) -> os.stat_result:
            info = real_fstat(fd)
            if os.path.samestat(info, foreign):
                fields = list(info)
                fields[4] = os.geteuid() + 1
                return os.stat_result(fields)
            return info

        for target in (path, directory, parent):
            foreign = target.stat()
            with (
                self.subTest(foreign_owner=target.name),
                mock.patch("os.fstat", foreign_owner),
                self.assertRaises(failclosed.Denied),
            ):
                failclosed.load_config(path, allow_user_owned=True)
        os.link(path, directory / "alias.json")
        with self.assertRaises(failclosed.Denied):
            failclosed.load_config(path, allow_user_owned=True)

    def test_guard_requires_absolute_executable(self) -> None:
        for exe in ("guard", "./guard", "bin/guard"):
            with self.subTest(cli=exe), self.assertRaises(failclosed.Denied):
                failclosed.parse_args(["--client", "codex", "--", exe])
            with self.subTest(config=exe), self.assertRaises(failclosed.Denied):
                failclosed.validate_config({"guard": [exe]})

    def test_guard_ignores_inherited_path(self) -> None:
        for extra in ((), ("PATH",)):
            env = failclosed.build_guard_env({"PATH": "/tmp/attacker:."}, extra)
            self.assertEqual(env["PATH"], "/usr/bin:/bin")

    def test_file_confinement_size_symlink_parent_fifo_and_extension(self) -> None:
        oversize = self.tmp / "big.toml"
        oversize.write_bytes(b"#" * (failclosed.MAX_CONFIG_BYTES + 1))
        oversize.chmod(0o600)
        with self.assertRaises(failclosed.Denied):
            failclosed.load_config(oversize, allow_user_owned=True)

        real_dir = self.tmp / "real_dir"
        real_dir.mkdir(mode=0o700)
        real = real_dir / "policy.toml"
        real.write_text("schema_version = 1\n", encoding="utf-8")

        real.chmod(0o600)

        # Final symlink refused.
        link = self.tmp / "link.toml"
        os.symlink(real, link)
        with self.assertRaises(failclosed.Denied):
            failclosed.load_config(link, allow_user_owned=True)

        # Ancestor directory symlink refused (both absolute and relative).
        dir_link = self.tmp / "config_link"
        os.symlink(real_dir, dir_link)
        with self.assertRaises(failclosed.Denied):
            failclosed.load_config(dir_link / "policy.toml", allow_user_owned=True)

        prev_cwd = os.getcwd()
        try:
            os.chdir(self.tmp)
            with self.assertRaises(failclosed.Denied):
                failclosed.load_config(
                    Path("real_dir/policy.toml"), allow_user_owned=True
                )
            with self.assertRaises(failclosed.Denied):
                failclosed.load_config(real, allow_user_owned=True)
            with self.assertRaises(failclosed.Denied):
                failclosed.load_config(
                    Path("config_link/policy.toml"), allow_user_owned=True
                )
            with self.assertRaises(failclosed.Denied):
                failclosed.load_config(
                    Path("real_dir/../real_dir/policy.toml"), allow_user_owned=True
                )
        finally:
            os.chdir(prev_cwd)

        fifo = self.tmp / "pipe.toml"
        os.mkfifo(fifo)
        with self.assertRaises(failclosed.Denied):
            failclosed.load_config(fifo, allow_user_owned=True)

        bad_ext = self.tmp / "config.yaml"
        bad_ext.write_text("schema_version: 1\n", encoding="utf-8")
        with self.assertRaises(failclosed.Denied):
            failclosed.load_config(bad_ext, allow_user_owned=True)

        directory = self.tmp / "dir.toml"
        directory.mkdir()
        with self.assertRaises(failclosed.Denied):
            failclosed.load_config(directory, allow_user_owned=True)


class PureHelpersTests(unittest.TestCase):
    def test_only_configured_hook_can_publish_its_name(self) -> None:
        config = failclosed.parse_config_bytes(
            b'guard = ["/private/check.sh", "secret"]\ndiagnostic_hooks = ["check.sh"]\n'
            b'diagnostic_categories = ["hook-timeout"]',
            "toml",
        )
        for guard, reason, expected in (
            (config.guard, "hook-timeout", "hook-timeout hook=check.sh"),
            (config.guard, "hook-failed", "hook-denied hook=check.sh"),
            (("/other/check.sh", "secret"), "hook-timeout", "hook-timeout"),
            (("/private/check.sh", "changed"), "hook-timeout", "hook-timeout"),
        ):
            self.assertEqual(
                failclosed.deny_line(reason, config, guard),
                failclosed.DENY_PREFIX + expected,
            )

    def test_diagnostic_allowlists_are_closed_and_bounded(self) -> None:
        for key, bad in (
            (
                "diagnostic_hooks",
                [
                    "guard.sh",
                    [None],
                    ["../guard"],
                    ["guard\n"],
                    ["x" * 65],
                    ["a", "a"],
                    [str(n) for n in range(65)],
                ],
            ),
            (
                "diagnostic_categories",
                ["hook-failed", [[]], ["unknown"], ["hook-failed"] * 2],
            ),
        ):
            for value in bad:
                with (
                    self.subTest(key=key, value=value),
                    self.assertRaises(failclosed.Denied),
                ):
                    failclosed.validate_config({key: value})

    def test_only_exact_policy_tags_survive(self) -> None:
        for tag in ("git-credential-helper-unallowlisted", "worktree-policy-denied"):
            for candidate in (
                tag,
                tag + " secret",
                "secret\n" + tag,
                "hook-timeout",
                ["secret"],
            ):
                expected = tag if candidate == tag else "hook-denied"
                for code, out, err in (
                    (2, b"", f"{candidate}\n".encode()),
                    (
                        0,
                        json.dumps({"decision": "deny", "reason": candidate}).encode(),
                        b"",
                    ),
                    (
                        0,
                        json.dumps(
                            {
                                "hookSpecificOutput": {
                                    "permissionDecision": "deny",
                                    "permissionDecisionReason": candidate,
                                }
                            }
                        ).encode(),
                        b"",
                    ),
                ):
                    with (
                        self.subTest(code=code, candidate=candidate),
                        self.assertRaises(failclosed.Denied) as caught,
                    ):
                        failclosed.judge(code, out, err, False)
                    self.assertEqual(caught.exception.reason, expected)

    def test_builtin_timeouts_and_per_client_defaults(self) -> None:
        self.assertEqual(failclosed.ANTIGRAVITY_PROFILE.default_timeout, 10.0)
        self.assertEqual(failclosed.ANTIGRAVITY_PROFILE.timeout_ceiling, 120.0)
        self.assertEqual(failclosed.CODEX_PROFILE.default_timeout, 25.0)
        self.assertEqual(failclosed.CODEX_PROFILE.timeout_ceiling, 570.0)

        agy_parsed = failclosed.parse_args(
            ["--client", "antigravity", "--", "/bin/true"]
        )
        self.assertEqual(agy_parsed.timeout, 10.0)
        codex_parsed = failclosed.parse_args(["--client", "codex", "--", "/bin/true"])
        self.assertEqual(codex_parsed.timeout, 25.0)

        cfg = failclosed.validate_config(
            {
                "clients": {
                    "tight": {
                        "deny_exit": 2,
                        "deny_format": "stderr",
                        "allow_format": "passthrough",
                        "default_timeout": 7.5,
                        "timeout_ceiling": 30,
                    }
                }
            }
        )
        tight_parsed = failclosed.parse_args(
            ["--client", "tight", "--", "/bin/true"], cfg
        )
        self.assertEqual(tight_parsed.timeout, 7.5)

        cfg_top = failclosed.validate_config({"default_timeout": 14.0})
        agy_with_top = failclosed.parse_args(
            ["--client", "antigravity", "--", "/bin/true"], cfg_top
        )
        self.assertEqual(agy_with_top.timeout, 14.0)

    def test_detect_client_binds_to_first_flag_and_deny_helpers(self) -> None:
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--client", "antigravity", "--timeout", "bad"]
            ).name,
            "antigravity",
        )
        # First --client wins: codex first stays codex; antigravity first stays antigravity.
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--client", "codex", "--client", "antigravity"]
            ).name,
            "codex",
        )
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--client", "antigravity", "--client", "codex"]
            ).name,
            "antigravity",
        )
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--client", "codex", "--deny-protocol", "antigravity_json"]
            ).name,
            "codex",
        )
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--client", "corp_agy", "--deny-protocol", "antigravity_json"]
            ).deny_format,
            "antigravity_json",
        )
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--client", "corp_claude", "--deny-protocol", "claude_json"]
            ).deny_format,
            "claude_json",
        )
        # Missing option values before another option must not swallow the next flag.
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--client", "--deny-protocol", "antigravity_json"]
            ).deny_format,
            "antigravity_json",
        )
        self.assertEqual(
            RUNNER._emergency_detect_protocol(
                ["--client", "--deny-protocol", "antigravity_json"]
            ),
            "antigravity_json",
        )
        self.assertEqual(
            RUNNER._emergency_detect_protocol(
                ["--client", "--deny-protocol", "claude_json"]
            ),
            "claude_json",
        )
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--client", "codex", "--", "guard", "--client", "antigravity"]
            ).name,
            "codex",
        )
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--timeout", "--client", "antigravity"]
            ).name,
            "antigravity",
        )
        self.assertEqual(
            failclosed.detect_client_profile(
                ["--config", "antigravity.toml", "--client", "codex"]
            ).name,
            "codex",
        )
        self.assertEqual(
            failclosed.detect_client_profile(["--client", "nope"]).name, "codex"
        )

        self.assertEqual(failclosed.deny_exit_code(failclosed.ANTIGRAVITY_PROFILE), 0)
        self.assertEqual(
            failclosed.deny_exit_code(failclosed.ANTIGRAVITY_PROFILE, delivered=False),
            2,
        )
        self.assertEqual(failclosed.deny_exit_code(failclosed.CODEX_PROFILE), 2)

        agy_payload = failclosed.deny_stdout(
            failclosed.ANTIGRAVITY_PROFILE, "bad\nreason\x00here"
        )
        assert agy_payload is not None
        self.assertEqual(
            json.loads(agy_payload),
            {
                "decision": "deny",
                "reason": "shit fail-closed: denied: wrapper-invalid-settings",
            },
        )
        claude_payload = failclosed.deny_stdout(
            failclosed.CLAUDE_JSON_FALLBACK_PROFILE, "blocked"
        )
        assert claude_payload is not None
        self.assertEqual(
            json.loads(claude_payload),
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "shit fail-closed: denied: wrapper-invalid-settings",
                }
            },
        )
        self.assertIsNone(failclosed.deny_stdout(failclosed.CODEX_PROFILE, "blocked"))

    def test_extract_config_path_and_parse_args(self) -> None:
        self.assertIsNone(
            failclosed.extract_config_path(
                ["--client", "codex", "--", "guard", "--config", "x.toml"]
            )
        )
        self.assertEqual(
            failclosed.extract_config_path(["--config", "a.toml", "--client", "codex"]),
            "a.toml",
        )
        with self.assertRaises(failclosed.Denied):
            failclosed.extract_config_path(["--config", "a.toml", "--config", "b.toml"])
        with self.assertRaises(failclosed.Denied):
            failclosed.extract_config_path(["--config"])
        with self.assertRaises(failclosed.Denied):
            failclosed.extract_config_path(["--config=a.toml"])
        with self.assertRaises(failclosed.Denied):
            failclosed.extract_config_source(
                ["--config", "a.toml", "--user-config", "b.toml"]
            )
        self.assertEqual(
            failclosed.extract_config_source(
                ["--config", "a.toml", "--", "--user-config", "b.toml"]
            ),
            ("a.toml", False),
        )

        cfg = failclosed.validate_config(
            {
                "default_timeout": 10,
                "silent_allow": True,
                "guard": ["/bin/true"],
                "clients": {
                    "custom_zero": {
                        "deny_exit": 0,
                        "deny_format": "antigravity_json",
                        "allow_format": "antigravity_json",
                        "timeout_ceiling": 30,
                    }
                },
            }
        )
        parsed = failclosed.parse_args(["--client", "codex"], cfg)
        self.assertEqual(parsed.guard, ("/bin/true",))
        self.assertTrue(parsed.silent_allow)
        self.assertEqual(parsed.timeout, 10.0)

        # Custom exit-0 client requires matching --deny-protocol on CLI.
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_args(["--client", "custom_zero", "--", "/bin/true"], cfg)
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_args(
                [
                    "--client",
                    "custom_zero",
                    "--deny-protocol",
                    "stderr",
                    "--",
                    "/bin/true",
                ],
                cfg,
            )
        custom_parsed = failclosed.parse_args(
            [
                "--client",
                "custom_zero",
                "--deny-protocol",
                "antigravity_json",
                "--",
                "/bin/true",
            ],
            cfg,
        )
        self.assertEqual(custom_parsed.profile.name, "custom_zero")

        # Repeated or invalid --deny-protocol, empty after `--`, repeated `--timeout`.
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_args(
                [
                    "--client",
                    "codex",
                    "--deny-protocol",
                    "stderr",
                    "--deny-protocol",
                    "stderr",
                    "--",
                    "/bin/true",
                ],
                cfg,
            )
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_args(
                ["--client", "codex", "--deny-protocol", "bogus", "--", "/bin/true"],
                cfg,
            )
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_args(["--client", "codex", "--"], cfg)
        with self.assertRaises(failclosed.Denied):
            failclosed.parse_args(
                [
                    "--client",
                    "codex",
                    "--timeout",
                    "1",
                    "--timeout",
                    "2",
                    "--",
                    "/bin/true",
                ],
                cfg,
            )

    def test_judge_requires_explicit_allow_decision(self) -> None:
        # Ambiguous objects without an explicit allow decision MUST be denied.
        for raw in (
            b"{}",
            b'{"hookSpecificOutput": {}}',
            b'{"systemMessage": "ok"}',
            b'{"hookSpecificOutput": {"hookEventName": "PreToolUse"}}',
            b'{"hookSpecificOutput": {"updatedInput": {"command": "ls"}}}',
        ):
            for allow_format in ("passthrough", "antigravity_json"):
                with (
                    self.subTest(raw=raw, allow_format=allow_format),
                    self.assertRaises(failclosed.Denied),
                ):
                    failclosed.judge(0, raw, b"", False, allow_format=allow_format)

        # Malformed optional protocol field types must be denied.
        bad_optional_payloads = [
            {
                "hookSpecificOutput": {"permissionDecision": "allow"},
                "systemMessage": 123,
            },
            {
                "hookSpecificOutput": {
                    "permissionDecision": "allow",
                    "hookEventName": ["PreToolUse"],
                }
            },
            {
                "hookSpecificOutput": {
                    "permissionDecision": "allow",
                    "permissionDecisionReason": True,
                }
            },
            {
                "hookSpecificOutput": {
                    "permissionDecision": "allow",
                    "additionalContext": {},
                }
            },
            {
                "hookSpecificOutput": {
                    "permissionDecision": "allow",
                    "updatedInput": "not-a-dict",
                }
            },
        ]
        for payload in bad_optional_payloads:
            with (
                self.subTest(payload=payload),
                self.assertRaises(failclosed.Denied),
            ):
                failclosed.judge(
                    0,
                    json.dumps(payload).encode("utf-8"),
                    b"",
                    False,
                    allow_format="passthrough",
                )

        # Valid optional protocol field types are accepted.
        valid_full = json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "permissionDecisionReason": "verified",
                    "additionalContext": "extra info",
                    "updatedInput": {"command": "ls -la"},
                },
                "systemMessage": "ok",
            }
        )
        self.assertEqual(
            failclosed.judge(
                0,
                valid_full.encode("utf-8"),
                b"",
                False,
                allow_format="passthrough",
            ),
            valid_full,
        )

        # Explicit allow decisions succeed.
        self.assertEqual(
            failclosed.judge(
                0, EXPLICIT_ALLOW_BYTES, b"", False, allow_format="passthrough"
            ),
            EXPLICIT_ALLOW,
        )
        self.assertEqual(
            failclosed.judge(
                0, b'{"decision": "allow"}', b"", False, allow_format="antigravity_json"
            ),
            '{"decision": "allow"}',
        )
        with self.assertRaises(failclosed.Denied):
            failclosed.judge(
                0, b'{"decision": "allow"}', b"", False, allow_format="passthrough"
            )
        with self.assertRaises(failclosed.Denied):
            failclosed.judge(
                0,
                b'{"decision": "allow", "extra": 1}',
                b"",
                False,
                allow_format="antigravity_json",
            )
        with self.assertRaises(failclosed.Denied):
            failclosed.judge(0, b"[" * 2000 + b"]" * 2000, b"", False)

    def test_runner_top_level_imports_are_minimal(self) -> None:
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        top_imports: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_imports.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
                top_imports.add(node.module or "")
        self.assertEqual(top_imports, {"os", "sys"})

    def test_sanitize_sys_path_and_build_guard_env(self) -> None:
        evil = str(self.tmp_dir_path())
        raw_paths = ["", "relative/dir", evil, sys.base_prefix]
        cleaned = RUNNER._sanitize_sys_path(
            str(ROOT), raw_sys_path=raw_paths, raw_pythonpath=evil
        )
        self.assertNotIn("", cleaned)
        self.assertNotIn("relative/dir", cleaned)
        self.assertNotIn(os.path.realpath(evil), cleaned)
        self.assertIn(os.path.realpath(str(ROOT)), cleaned)

        env = failclosed.build_guard_env(
            {
                "PATH": "/usr/bin:/bin",
                "HOME": "/home/user",
                "LC_ALL": "C",
                "XDG_CONFIG_HOME": "/home/user/.config",
                "SHIT_MODE": "strict",
                "SAFO_API_KEY": "secret",
                "UNALLOWLISTED_SECRET": "topsecret",
                "PYTHONPATH": "/tmp/evil",
                "LD_PRELOAD": "/tmp/evil.so",
                "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
                "CUSTOM_OPT": "yes",
            },
            pass_env=("CUSTOM_OPT",),
        )
        self.assertEqual(
            env,
            {
                "PATH": "/usr/bin:/bin",
                "HOME": "/home/user",
                "LC_ALL": "C",
                "XDG_CONFIG_HOME": "/home/user/.config",
                "CUSTOM_OPT": "yes",
            },
        )

    def tmp_dir_path(self) -> Path:
        return Path(tempfile.gettempdir()) / "shit-failclosed-evil-probe"

    def test_docs_cover_round1_limits_and_defaults(self) -> None:
        doc = (ROOT / "docs" / "failclosed.md").read_text(encoding="utf-8")
        self.assertIn("setsid()", doc)
        self.assertIn("sole blocking channel", doc)
        self.assertIn("--deny-protocol", doc)
        self.assertIn("`10`", doc)
        self.assertIn("`120`", doc)


class SubprocessWrapperTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(os.path.realpath(self._tmp.name))

    def guard(self, body: str, name: str = "guard.py") -> Path:
        path = self.tmp / name
        path.write_text("import sys\n" + textwrap.dedent(body), encoding="utf-8")
        return path

    def wrap_raw(
        self,
        argv: list[str],
        stdin: str = EVENT,
        env_extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {"PATH": os.environ.get("PATH", "")}
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(SCRIPT), *argv],
            input=stdin,
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
            check=False,
        )

    def wrap(
        self,
        guard_argv: list[str],
        client: str = "codex",
        timeout: str = "5",
        extra: tuple[str, ...] = (),
        stdin: str = EVENT,
    ) -> subprocess.CompletedProcess[str]:
        return self.wrap_raw(
            ["--client", client, "--timeout", timeout, *extra, "--", *guard_argv],
            stdin=stdin,
        )

    def run_guard(self, body: str, **kw: Any) -> subprocess.CompletedProcess[str]:
        return self.wrap([sys.executable, str(self.guard(body))], **kw)

    def assert_denied(
        self, done: subprocess.CompletedProcess[str], client: str = "codex"
    ) -> None:
        self.assertTrue(done.stderr.strip(), "a denial names its reason on stderr")
        if client == "antigravity":
            self.assertEqual(
                done.returncode, 0, (done.returncode, done.stdout, done.stderr)
            )
            payload = json.loads(done.stdout)
            self.assertEqual(set(payload), {"decision", "reason"}, payload)
            self.assertEqual(payload["decision"], "deny")
            self.assertIsInstance(payload["reason"], str)
            self.assertTrue(
                payload["reason"].startswith("shit fail-closed: denied: "), payload
            )
            self.assertNotIn("hookSpecificOutput", payload)
        else:
            self.assertEqual(
                done.returncode, 2, (done.returncode, done.stdout, done.stderr)
            )
            self.assertEqual(done.stdout, "")

    def test_wrapper_launch_and_json_categories(self) -> None:
        unused = self.tmp / "path-secret" / "check.sh"
        blocked = self.guard("pass", "blocked-secret")
        for argv, category in (
            ([str(unused)], "hook-missing"),
            ([str(blocked)], "hook-not-executable"),
            (["relative-secret"], "hook-unsafe-path"),
            ([sys.executable, "-c", "print('bad-secret')"], "hook-invalid-json"),
        ):
            with self.subTest(category=category):
                done = self.wrap(argv)
                self.assert_denied(done)
                self.assertEqual(done.stderr, failclosed.DENY_PREFIX + category + "\n")

    def test_wrapper_configured_basename(self) -> None:
        unused = self.tmp / "path-secret" / "check.sh"
        config = self.tmp / "wrapper.json"
        for categories, label in (
            (["hook-missing"], "hook-missing"),
            ([], "hook-denied"),
        ):
            config.write_text(
                json.dumps(
                    {
                        "guard": [str(unused), "arg-secret"],
                        "diagnostic_hooks": ["check.sh"],
                        "diagnostic_categories": categories,
                    }
                ),
                encoding="utf-8",
            )
            config.chmod(0o600)
            args = ["--user-config", str(config), "--client", "antigravity"]
            done = self.wrap_raw(args)
            self.assert_denied(done, "antigravity")
            expected = failclosed.DENY_PREFIX + label + " hook=check.sh"
            self.assertEqual(done.stderr, expected + "\n")
            self.assertEqual(json.loads(done.stdout)["reason"], expected)
            override = self.wrap_raw([*args, "--", str(self.tmp / "check.sh")])
            self.assert_denied(override, "antigravity")
            self.assertEqual(override.stderr, failclosed.DENY_PREFIX + label + "\n")
            self.assertNotIn("check.sh", override.stdout)

    def test_wrapper_suppresses_secrets_from_guard_and_event(self) -> None:
        guard = self.guard("""
            import os,json
            secret = " ".join([os.environ["USER"],sys.argv[1],sys.stdin.read(),"credential-secret"])
            print(secret,file=sys.stderr)
            print(json.dumps({"decision":"deny","reason":secret}))
            sys.exit(int(sys.argv[2]))
        """)
        for code in ("0", "2"):
            done = self.wrap_raw(
                [
                    "--client",
                    "antigravity",
                    "--",
                    sys.executable,
                    str(guard),
                    "argument-secret",
                    code,
                ],
                stdin="event-secret",
                env_extra={"USER": "env-secret"},
            )
            self.assert_denied(done, "antigravity")
            expected = failclosed.DENY_PREFIX + "hook-denied"
            self.assertEqual(done.stderr, expected + "\n")
            self.assertEqual(
                json.loads(done.stdout), {"decision": "deny", "reason": expected}
            )

    def test_guard_failures_become_deny_for_both_clients(self) -> None:
        cases = [
            ("crash", "raise RuntimeError('boom')\n"),
            ("exit_1", "sys.exit(1)\n"),
            ("exit_3", "sys.exit(3)\n"),
            ("signal", "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"),
            ("bad_json", "print('not json{')\n"),
            ("non_object_json", "print('[1]')\n"),
            ("empty_default", "pass\n"),
            ("empty_object", "print('{}')\n"),
            ("empty_hook_output", "print('{\"hookSpecificOutput\": {}}')\n"),
            ("system_message_only", 'print(\'{"systemMessage": "ok"}\')\n'),
            ("oversize", "sys.stdout.write('x' * (3 * 1024 * 1024))\n"),
        ]
        for client in ("codex", "antigravity"):
            for label, body in cases:
                with self.subTest(client=client, case=label):
                    done = self.run_guard(body, client=client)
                    self.assert_denied(done, client)
                    if label == "crash":
                        self.assertNotIn("boom", done.stderr)
                        self.assertNotIn("boom", done.stdout)

    def test_timeout_missing_and_no_guard_become_deny(self) -> None:
        for client in ("codex", "antigravity"):
            with self.subTest(client=client, case="timeout"):
                done = self.run_guard(
                    "import time\ntime.sleep(60)\n", client=client, timeout="1"
                )
                self.assert_denied(done, client)
                self.assertIn("hook-timeout", done.stderr)
                if client == "antigravity":
                    self.assertIn("hook-timeout", json.loads(done.stdout)["reason"])
            with self.subTest(client=client, case="missing_guard"):
                self.assert_denied(
                    self.wrap([str(self.tmp / "no-such-guard")], client=client), client
                )
            with self.subTest(client=client, case="no_guard"):
                self.assert_denied(self.wrap([], client=client), client)

    def test_ask_returns_only_fixed_handoff_for_both_clients(self) -> None:
        for client in ("codex", "antigravity"):
            for payload in (
                {"decision": "ask", "reason": "private"},
                {
                    "hookSpecificOutput": {
                        "permissionDecision": "ask",
                        "permissionDecisionReason": "private",
                    }
                },
            ):
                with self.subTest(client=client, payload=payload):
                    done = self.run_guard(
                        f"print({json.dumps(payload)!r})\n", client=client
                    )
                    self.assert_denied(done, client)
                    self.assertNotIn("private", done.stderr + done.stdout)
                    self.assertEqual(
                        json.loads(done.stderr.removeprefix(failclosed.DENY_PREFIX)),
                        {
                            "decision": "deny",
                            "reason": "no-handler",
                            "next_action": "retry-interactively",
                        },
                    )
                    if client == "antigravity":
                        self.assertEqual(
                            json.loads(done.stdout)["reason"], done.stderr.strip()
                        )

    def test_unsupported_codex_fields_become_deny(self) -> None:
        for payload in (
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                }
            },
            {"decision": "approve"},
            {"continue": False},
            {"stopReason": "x"},
            {"suppressOutput": True},
        ):
            with self.subTest(payload=payload):
                self.assert_denied(
                    self.run_guard(f"print({json.dumps(json.dumps(payload))})\n")
                )

    def test_allow_paths_for_codex_and_antigravity(self) -> None:
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
            },
            "systemMessage": "ok",
        }
        done_codex = self.run_guard(
            f"sys.stdin.read()\nprint({json.dumps(json.dumps(out))})\n", client="codex"
        )
        self.assertEqual(done_codex.returncode, 0, done_codex.stderr)
        self.assertEqual(json.loads(done_codex.stdout), out)

        done_agy = self.run_guard(
            f"sys.stdin.read()\nprint({json.dumps(json.dumps(out))})\n",
            client="antigravity",
        )
        self.assertEqual(done_agy.returncode, 0, done_agy.stderr)
        self.assertEqual(done_agy.stderr, "")
        self.assertEqual(json.loads(done_agy.stdout), {"decision": "allow"})
        self.assertNotIn("hookSpecificOutput", done_agy.stdout)
        self.assertNotIn("systemMessage", done_agy.stdout)

        done_native_agy = self.run_guard(
            'sys.stdin.read()\nprint(\'{"decision": "allow"}\')\n', client="antigravity"
        )
        self.assertEqual(done_native_agy.returncode, 0)
        self.assertEqual(json.loads(done_native_agy.stdout), {"decision": "allow"})

        self.assert_denied(
            self.run_guard(
                'sys.stdin.read()\nprint(\'{"decision": "allow"}\')\n', client="codex"
            )
        )

    def test_silent_allow_flag(self) -> None:
        done_codex = self.run_guard(
            "sys.stdin.read()\n", client="codex", extra=("--silent-allow",)
        )
        self.assertEqual((done_codex.returncode, done_codex.stdout), (0, ""))

        done_agy = self.run_guard(
            "sys.stdin.read()\n", client="antigravity", extra=("--silent-allow",)
        )
        self.assertEqual((done_agy.returncode, done_agy.stderr), (0, ""))
        self.assertEqual(json.loads(done_agy.stdout), {"decision": "allow"})

        for client in ("codex", "antigravity"):
            with self.subTest(client=client):
                self.assert_denied(
                    self.run_guard(
                        "sys.exit(1)\n", client=client, extra=("--silent-allow",)
                    ),
                    client,
                )
        self.assert_denied(self.run_guard("print(' ')\n", extra=("--silent-allow",)))

    def test_guard_exit_two_and_deny_json(self) -> None:
        for client in ("codex", "antigravity"):
            with self.subTest(client=client, case="exit_2"):
                done = self.run_guard(
                    "sys.stderr.write('policy says no')\nsys.exit(2)\n", client=client
                )
                self.assert_denied(done, client)
                self.assertEqual(done.stderr, failclosed.DENY_PREFIX + "hook-denied\n")
                if client == "antigravity":
                    self.assertEqual(
                        json.loads(done.stdout),
                        {
                            "decision": "deny",
                            "reason": "shit fail-closed: denied: hook-denied",
                        },
                    )
            with self.subTest(client=client, case="deny_json"):
                out = {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "no",
                    }
                }
                done = self.run_guard(
                    f"print({json.dumps(json.dumps(out))})\n", client=client
                )
                self.assert_denied(done, client)
                self.assertEqual(done.stderr, failclosed.DENY_PREFIX + "hook-denied\n")
                if client == "antigravity":
                    self.assertEqual(
                        json.loads(done.stdout),
                        {
                            "decision": "deny",
                            "reason": "shit fail-closed: denied: hook-denied",
                        },
                    )
            with self.subTest(client=client, case="exit_2_with_allow_json"):
                done = self.run_guard(
                    f"print({json.dumps(EXPLICIT_ALLOW)})\nsys.exit(2)\n", client=client
                )
                self.assert_denied(done, client)

    def test_event_passthrough_hostile_json_and_timeout_ceilings(self) -> None:
        body = (
            "import json\n"
            "ev = json.load(sys.stdin)\n"
            "print(json.dumps({'hookSpecificOutput': {'hookEventName': 'PreToolUse', "
            "'permissionDecision': 'allow'}, 'systemMessage': ev['tool_name']}))\n"
        )
        done = self.run_guard(body)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout)["systemMessage"], "Bash")

        unknown = self.wrap(
            [sys.executable, str(self.guard(f"print({json.dumps(EXPLICIT_ALLOW)})\n"))],
            client="nope",
        )
        self.assertEqual(unknown.returncode, 2)
        self.assertTrue(unknown.stderr.strip())

        self.assert_denied(
            self.run_guard('print(\'{"error": "policy engine unavailable"}\')\n')
        )
        deny = '{"permissionDecision": "deny", "permissionDecisionReason": "no"}'
        self.assert_denied(
            self.run_guard(
                f'print(\'{{"hookSpecificOutput": {deny}, "hookSpecificOutput": {{}}}}\')\n'
            )
        )
        self.assert_denied(
            self.run_guard(
                'print(\'{"hookSpecificOutput": {"permissionDecision": "allow"}, "systemMessage": "\\\\ud800"}\')\n'
            )
        )
        self.assert_denied(
            self.run_guard(
                'print(\'{"hookSpecificOutput": {"permissionDecision": "allow"}, "systemMessage": NaN}\')\n'
            )
        )
        # Codex ceiling: 570 allowed, 600 denied.
        allow_script = f"sys.stdin.read()\nprint({json.dumps(EXPLICIT_ALLOW)})\n"
        self.assert_denied(self.run_guard(allow_script, client="codex", timeout="600"))
        self.assertEqual(
            self.run_guard(allow_script, client="codex", timeout="570").returncode, 0
        )
        # Antigravity ceiling: 120 allowed, 121 denied.
        self.assert_denied(
            self.run_guard(allow_script, client="antigravity", timeout="121"),
            "antigravity",
        )
        self.assertEqual(
            self.run_guard(
                allow_script, client="antigravity", timeout="120"
            ).returncode,
            0,
        )

    def test_allow_with_non_ascii_survives_ascii_stdout(self) -> None:
        allow = json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                },
                "systemMessage": "caf\u00e9",
            },
            ensure_ascii=False,
        )
        path = self.guard(
            f"sys.stdin.buffer.read()\nsys.stdout.buffer.write({allow.encode()!r})\n"
        )
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONIOENCODING": "ascii"}
        done = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--client",
                "codex",
                "--",
                sys.executable,
                str(path),
            ],
            input=EVENT.encode(),
            capture_output=True,
            env=env,
            timeout=30,
            check=False,
        )
        self.assertEqual((done.returncode, done.stdout), (0, allow.encode()))

    def test_custom_configured_clients_and_deny_protocol_binding(self) -> None:
        guard_allow = self.guard("sys.stdin.read()\n", name="silent_guard.py")
        guard_fail = self.guard("sys.exit(1)\n", name="fail_guard.py")
        cfg_file = self.tmp / "custom.toml"
        cfg_file.write_text(
            textwrap.dedent(
                f"""
                schema_version = 1
                default_timeout = 2
                silent_allow = true
                guard = [{json.dumps(sys.executable)}, {json.dumps(str(guard_allow))}]

                [clients.claude_custom]
                deny_exit = 0
                deny_format = "claude_json"
                allow_format = "passthrough"
                timeout_ceiling = 10

                [clients.corp_agy]
                deny_exit = 0
                deny_format = "antigravity_json"
                allow_format = "antigravity_json"
                timeout_ceiling = 20

                [clients.strict_cli]
                deny_exit = 3
                deny_format = "stderr"
                allow_format = "passthrough"
                timeout_ceiling = 2
                silent_allow = false
                """
            ),
            encoding="utf-8",
        )

        cfg_file.chmod(0o600)
        # Custom exit-0 client WITHOUT --deny-protocol is denied in its configured exit-0 JSON format.
        done_missing_proto = self.wrap_raw(
            ["--user-config", str(cfg_file), "--client", "claude_custom"]
        )
        self.assertEqual(done_missing_proto.returncode, 0, done_missing_proto.stderr)
        self.assertEqual(
            json.loads(done_missing_proto.stdout)["hookSpecificOutput"][
                "permissionDecision"
            ],
            "deny",
        )
        self.assertIn("wrapper-invalid-settings", done_missing_proto.stderr)

        # Config-supplied guard + silent_allow without `--`, with matching --deny-protocol.
        done_allow = self.wrap_raw(
            [
                "--user-config",
                str(cfg_file),
                "--client",
                "claude_custom",
                "--deny-protocol",
                "claude_json",
            ]
        )
        self.assertEqual(
            (done_allow.returncode, done_allow.stdout, done_allow.stderr), (0, "", "")
        )

        # Custom claude_json client denies with exit 0 + hookSpecificOutput deny JSON.
        done_deny = self.wrap_raw(
            [
                "--user-config",
                str(cfg_file),
                "--client",
                "claude_custom",
                "--deny-protocol",
                "claude_json",
                "--",
                sys.executable,
                str(guard_fail),
            ]
        )
        self.assertEqual(done_deny.returncode, 0, done_deny.stderr)
        payload = json.loads(done_deny.stdout)
        self.assertEqual(payload["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertTrue(
            payload["hookSpecificOutput"]["permissionDecisionReason"].startswith(
                "shit fail-closed: denied: "
            )
        )

        # Missing or corrupt config with custom exit-0 client + --deny-protocol STILL exits 0 + deny JSON!
        missing_cfg = self.tmp / "does_not_exist.toml"
        done_missing_agy = self.wrap_raw(
            [
                "--user-config",
                str(missing_cfg),
                "--client",
                "corp_agy",
                "--deny-protocol",
                "antigravity_json",
                "--",
                sys.executable,
                str(guard_allow),
            ]
        )
        self.assert_denied(done_missing_agy, "antigravity")

        corrupt_cfg = self.tmp / "corrupt.toml"
        corrupt_cfg.write_text("not valid = [toml\n", encoding="utf-8")
        done_corrupt_claude = self.wrap_raw(
            [
                "--user-config",
                str(corrupt_cfg),
                "--client",
                "claude_custom",
                "--deny-protocol",
                "claude_json",
                "--",
                sys.executable,
                str(guard_allow),
            ]
        )
        self.assertEqual(done_corrupt_claude.returncode, 0, done_corrupt_claude.stderr)
        self.assertEqual(
            json.loads(done_corrupt_claude.stdout)["hookSpecificOutput"][
                "permissionDecision"
            ],
            "deny",
        )

        # CLI parse error after loading custom config uses custom client's exit-0 JSON protocol.
        done_bad_timeout = self.wrap_raw(
            [
                "--user-config",
                str(cfg_file),
                "--client",
                "claude_custom",
                "--deny-protocol",
                "claude_json",
                "--timeout",
                "bad",
                "--",
                "/bin/true",
            ]
        )
        self.assertEqual(done_bad_timeout.returncode, 0, done_bad_timeout.stderr)
        self.assertEqual(
            json.loads(done_bad_timeout.stdout)["hookSpecificOutput"][
                "permissionDecision"
            ],
            "deny",
        )

        # Custom stderr client with deny_exit = 3 and ceiling = 2.
        done_strict_over = self.wrap_raw(
            [
                "--user-config",
                str(cfg_file),
                "--client",
                "strict_cli",
                "--timeout",
                "5",
                "--",
                sys.executable,
                str(guard_allow),
            ]
        )
        self.assertEqual(done_strict_over.returncode, 3)
        self.assertEqual(done_strict_over.stdout, "")

        # Broken config with `--client antigravity` still uses Antigravity's exit-0 deny JSON.
        bad_cfg = self.tmp / "broken.toml"
        bad_cfg.write_text("unknown_key = 1\n", encoding="utf-8")
        done_bad_cfg = self.wrap_raw(
            [
                "--user-config",
                str(bad_cfg),
                "--client",
                "antigravity",
                "--",
                sys.executable,
                str(guard_allow),
            ]
        )
        self.assert_denied(done_bad_cfg, "antigravity")

    def test_event_left_open_is_bounded_deny(self) -> None:
        body = self.guard(f"print({json.dumps(EXPLICIT_ALLOW)})\n")
        env = {"PATH": os.environ.get("PATH", "")}
        for client in ("codex", "antigravity"):
            with self.subTest(client=client):
                argv = [
                    sys.executable,
                    str(SCRIPT),
                    "--client",
                    client,
                    "--timeout",
                    "1",
                    "--",
                    sys.executable,
                    str(body),
                ]
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                )
                assert (
                    proc.stdin is not None
                    and proc.stdout is not None
                    and proc.stderr is not None
                )
                proc.stdin.write(EVENT)
                proc.stdin.flush()
                try:
                    code = proc.wait(timeout=10)
                    out, err = proc.stdout.read(), proc.stderr.read()
                finally:
                    proc.stdin.close()
                    proc.stdout.close()
                    proc.stderr.close()
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
                done = subprocess.CompletedProcess(argv, code, out, err)
                self.assert_denied(done, client)
                self.assertIn("wrapper-event-timeout", err)

    def test_closed_stderr_and_closed_stdout_and_undrained_stdout(self) -> None:
        env = {"PATH": os.environ.get("PATH", "")}

        # Closed stderr under codex still exits 2.
        r1, w1 = os.pipe()
        os.close(r1)
        try:
            done1 = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--client",
                    "codex",
                    "--timeout",
                    "5",
                    "--",
                    sys.executable,
                    str(self.guard("sys.exit(1)\n")),
                ],
                input=EVENT.encode(),
                stdout=subprocess.PIPE,
                stderr=w1,
                env=env,
                timeout=30,
                check=False,
            )
        finally:
            os.close(w1)
        self.assertEqual(done1.returncode, 2)

        # Closed stdout under antigravity exits 2 instead of silent 0.
        r2, w2 = os.pipe()
        os.close(r2)
        try:
            done2 = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--client",
                    "antigravity",
                    "--timeout",
                    "5",
                    "--",
                    sys.executable,
                    str(self.guard("sys.exit(1)\n")),
                ],
                input=EVENT.encode(),
                stdout=w2,
                stderr=subprocess.PIPE,
                env=env,
                timeout=30,
                check=False,
            )
        finally:
            os.close(w2)
        self.assertEqual(done2.returncode, 2)
        self.assertIn(b"shit fail-closed: denied:", done2.stderr)

        # Undrained stdout cannot hold an allow past the deadline.
        big = json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                },
                "systemMessage": "x" * 900_000,
            }
        )
        big_guard = self.guard(
            f"sys.stdin.read()\nsys.stdout.write({big!r})\n", name="big.py"
        )
        r3, w3 = os.pipe()
        try:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--client",
                    "codex",
                    "--timeout",
                    "1",
                    "--",
                    sys.executable,
                    str(big_guard),
                ],
                stdin=subprocess.PIPE,
                stdout=w3,
                env=env,
            )
            assert proc.stdin is not None
            proc.stdin.write(EVENT.encode())
            proc.stdin.close()
            try:
                code = proc.wait(timeout=20)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
        finally:
            os.close(w3)
            os.close(r3)
        self.assertEqual(code, 2)

    def test_cli_parse_errors_and_conflicting_clients(self) -> None:
        antigravity_bad = [
            [
                "--client",
                "antigravity",
                "--timeout",
                "not-a-number",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            [
                "--client",
                "antigravity",
                "--timeout",
                "0",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            [
                "--client",
                "antigravity",
                "--timeout",
                "999",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            ["--client", "antigravity"],
            [
                "--client",
                "antigravity",
                "--unknown-flag",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            ["--unknown-flag", "--client", "antigravity"],
            ["--client=antigravity", "--", sys.executable, "-c", "pass"],
            ["--client", "--deny-protocol", "antigravity_json", "--", "/bin/true"],
        ]
        for bad_argv in antigravity_bad:
            with self.subTest(bad_argv=bad_argv):
                self.assert_denied(self.wrap_raw(bad_argv), "antigravity")

        self.assert_denied(
            self.wrap_raw(
                [
                    "--client",
                    "codex",
                    "--timeout",
                    "bad",
                    "--",
                    "guard",
                    "--client",
                    "antigravity",
                ]
            ),
            "codex",
        )

        # First --client / --deny-protocol wins: later injected flags cannot switch Codex to exit 0.
        conflicts = [
            (
                [
                    "--client",
                    "antigravity",
                    "--client",
                    "codex",
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ],
                "antigravity",
            ),
            (
                [
                    "--client",
                    "codex",
                    "--client",
                    "antigravity",
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ],
                "codex",
            ),
            (
                [
                    "--client",
                    "antigravity",
                    "--client",
                    "antigravity",
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ],
                "antigravity",
            ),
            (
                [
                    "--client",
                    "codex",
                    "--client=antigravity",
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ],
                "codex",
            ),
            (
                [
                    "--client=antigravity",
                    "--client",
                    "codex",
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ],
                "antigravity",
            ),
            (
                [
                    "--client",
                    "codex",
                    "--deny-protocol",
                    "antigravity_json",
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ],
                "codex",
            ),
            (
                [
                    "--client",
                    "codex",
                    "--client",
                    "codex",
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ],
                "codex",
            ),
            (
                [
                    "--client",
                    "",
                    "--client",
                    "antigravity",
                    "--",
                    sys.executable,
                    "-c",
                    "pass",
                ],
                "codex",
            ),
        ]
        for bad_argv, expected in conflicts:
            with self.subTest(bad_argv=bad_argv):
                self.assert_denied(self.wrap_raw(bad_argv), expected)

    def test_sigterm_during_guard_denies_and_reaps_group(self) -> None:
        env = {"PATH": os.environ.get("PATH", "")}
        for client in ("codex", "antigravity"):
            with self.subTest(client=client):
                guard_pid_file = self.tmp / f"guard_{client}.pid"
                child_pid_file = self.tmp / f"child_{client}.pid"
                script = self.guard(
                    f"""
                    import os, pathlib, subprocess, time
                    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
                    pathlib.Path({str(child_pid_file)!r}).write_text(str(child.pid))
                    pathlib.Path({str(guard_pid_file)!r}).write_text(str(os.getpid()))
                    time.sleep(60)
                    """,
                    name=f"sigterm_{client}.py",
                )
                argv = [
                    sys.executable,
                    str(SCRIPT),
                    "--client",
                    client,
                    "--timeout",
                    "30",
                    "--",
                    sys.executable,
                    str(script),
                ]
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                )
                assert (
                    proc.stdin is not None
                    and proc.stdout is not None
                    and proc.stderr is not None
                )
                proc.stdin.write(EVENT)
                proc.stdin.close()
                try:
                    wait_deadline = time.monotonic() + 10.0
                    while time.monotonic() < wait_deadline:
                        if (
                            guard_pid_file.exists()
                            and child_pid_file.exists()
                            and guard_pid_file.read_text().strip()
                            and child_pid_file.read_text().strip()
                        ):
                            break
                        time.sleep(0.05)
                    else:
                        self.fail("guard did not start in time")
                    guard_pid = int(guard_pid_file.read_text().strip())
                    child_pid = int(child_pid_file.read_text().strip())
                    proc.terminate()
                    code = proc.wait(timeout=10)
                    out, err = proc.stdout.read(), proc.stderr.read()
                finally:
                    proc.stdout.close()
                    proc.stderr.close()
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
                done = subprocess.CompletedProcess(argv, code, out, err)
                self.assert_denied(done, client)
                self.assertIn("terminated", err)
                _wait_pid_dead(guard_pid)
                _wait_pid_dead(child_pid, allow_zombie=True)

    def test_devnull_and_pipe_inheriting_grandchildren_are_killed(self) -> None:
        for client in ("codex", "antigravity"):
            with self.subTest(client=client, case="devnull_normal_allow"):
                gc_pid_file = self.tmp / f"gc_devnull_{client}.pid"
                body = f"""
                import pathlib, subprocess
                sys.stdin.read()
                child = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(60)"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                pathlib.Path({str(gc_pid_file)!r}).write_text(str(child.pid))
                print({json.dumps(EXPLICIT_ALLOW)})
                """
                done = self.run_guard(body, client=client)
                self.assertEqual(
                    done.returncode, 0, (done.returncode, done.stdout, done.stderr)
                )
                if client == "antigravity":
                    self.assertEqual(json.loads(done.stdout), {"decision": "allow"})
                else:
                    self.assertEqual(
                        json.loads(done.stdout), json.loads(EXPLICIT_ALLOW)
                    )
                _wait_pid_dead(int(gc_pid_file.read_text().strip()), allow_zombie=True)

            with self.subTest(client=client, case="pipe_inheriting_timeout"):
                gc_pid_file = self.tmp / f"gc_pipe_{client}.pid"
                body = f"""
                import pathlib, subprocess
                child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
                pathlib.Path({str(gc_pid_file)!r}).write_text(str(child.pid))
                print({json.dumps(EXPLICIT_ALLOW)}, flush=True)
                """
                done = self.run_guard(body, client=client, timeout="0.5")
                self.assert_denied(done, client)
                self.assertIn("hook-timeout", done.stderr)
                _wait_pid_dead(int(gc_pid_file.read_text().strip()), allow_zombie=True)

    def test_guard_closing_stdin_early_is_denied(self) -> None:
        large_event = json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "x" * 262_144},
            }
        )
        early_close = f"sys.stdin.close()\nprint({json.dumps(EXPLICIT_ALLOW)})\n"
        for client in ("codex", "antigravity"):
            with self.subTest(client=client):
                done = self.run_guard(early_close, client=client, stdin=large_event)
                self.assert_denied(done, client)
                self.assertIn("hook-closed-stdin", done.stderr)

    def test_guard_env_allowlist_and_pass_env(self) -> None:
        probe = self.guard(
            """
            import json, os
            sys.stdin.read()
            seen = {
                "secret": "UNALLOWLISTED_SECRET" in os.environ,
                "pypath": "PYTHONPATH" in os.environ,
                "ld_preload": "LD_PRELOAD" in os.environ,
                "shit_var": os.environ.get("SHIT_TEST_VAR"),
                "custom": os.environ.get("CUSTOM_GUARD_OPT"),
            }
            print(
                json.dumps(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "allow",
                        },
                        "systemMessage": json.dumps(seen, sort_keys=True),
                    }
                )
            )
            """,
            name="env_probe.py",
        )
        cfg_file = self.tmp / "env_cfg.toml"
        cfg_file.write_text(
            'schema_version = 1\npass_env = ["CUSTOM_GUARD_OPT", "SHIT_TEST_VAR"]\n',
            encoding="utf-8",
        )
        cfg_file.chmod(0o600)
        extra_env = {
            "UNALLOWLISTED_SECRET": "1",
            "SAFO_API_KEY": "secret",
            "PYTHONPATH": str(self.tmp),
            "LD_PRELOAD": "/nonexistent/evil.so",
            "SHIT_TEST_VAR": "visible",
            "CUSTOM_GUARD_OPT": "forwarded",
        }
        done_default = self.wrap_raw(
            ["--client", "codex", "--", sys.executable, str(probe)],
            env_extra=extra_env,
        )
        self.assertEqual(done_default.returncode, 0, done_default.stderr)
        seen_default = json.loads(json.loads(done_default.stdout)["systemMessage"])
        self.assertEqual(
            seen_default,
            {
                "secret": False,
                "pypath": False,
                "ld_preload": False,
                "shit_var": None,
                "custom": None,
            },
        )

        done_pass = self.wrap_raw(
            [
                "--user-config",
                str(cfg_file),
                "--client",
                "codex",
                "--",
                sys.executable,
                str(probe),
            ],
            env_extra=extra_env,
        )
        self.assertEqual(done_pass.returncode, 0, done_pass.stderr)
        seen_pass = json.loads(json.loads(done_pass.stdout)["systemMessage"])
        self.assertEqual(
            seen_pass,
            {
                "secret": False,
                "pypath": False,
                "ld_preload": False,
                "shit_var": "visible",
                "custom": "forwarded",
            },
        )

    def test_rogue_pythonpath_cannot_hijack_wrapper_imports(self) -> None:
        evil_dir = self.tmp / "evil_pypath"
        (evil_dir / "shit").mkdir(parents=True)
        (evil_dir / "selectors.py").write_text(
            "raise RuntimeError('hijacked selectors')\n", encoding="utf-8"
        )
        (evil_dir / "shit" / "__init__.py").write_text("", encoding="utf-8")
        (evil_dir / "shit" / "failclosed.py").write_text(
            "raise RuntimeError('hijacked failclosed')\n", encoding="utf-8"
        )
        guard_ok = self.guard(
            f"sys.stdin.read()\nprint({json.dumps(EXPLICIT_ALLOW)})\n",
            name="ok_guard.py",
        )
        done = self.wrap_raw(
            ["--client", "codex", "--", sys.executable, str(guard_ok)],
            env_extra={"PYTHONPATH": str(evil_dir)},
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), json.loads(EXPLICIT_ALLOW))

    def test_broken_package_import_emergency_fallback_fails_closed(
        self,
    ) -> None:
        broken_root = self.tmp / "broken_repo"
        (broken_root / "scripts").mkdir(parents=True)
        (broken_root / "shit").mkdir(parents=True)
        shutil.copy2(SCRIPT, broken_root / "scripts" / "failclosed_run.py")
        (broken_root / "shit" / "__init__.py").write_text("", encoding="utf-8")
        (broken_root / "shit" / "failclosed.py").write_text(
            "raise RuntimeError('corrupted install')\n", encoding="utf-8"
        )
        env = {"PATH": os.environ.get("PATH", "")}
        script_copy = broken_root / "scripts" / "failclosed_run.py"

        done_codex = subprocess.run(
            [sys.executable, str(script_copy), "--client", "codex", "--", "/bin/true"],
            input=EVENT,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assert_denied(done_codex, "codex")
        self.assertIn("wrapper-load-failed", done_codex.stderr)

        # Codex first + later --client antigravity stays Codex exit 2 even on broken import.
        done_conflict = subprocess.run(
            [
                sys.executable,
                str(script_copy),
                "--client",
                "codex",
                "--client",
                "antigravity",
                "--",
                "/bin/true",
            ],
            input=EVENT,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assert_denied(done_conflict, "codex")

        done_agy = subprocess.run(
            [
                sys.executable,
                str(script_copy),
                "--client",
                "antigravity",
                "--",
                "/bin/true",
            ],
            input=EVENT,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assert_denied(done_agy, "antigravity")
        self.assertIn("wrapper-load-failed", json.loads(done_agy.stdout)["reason"])

        # Missing --client value before --deny-protocol claude_json still emits Claude deny JSON.
        done_claude = subprocess.run(
            [
                sys.executable,
                str(script_copy),
                "--client",
                "--deny-protocol",
                "claude_json",
                "--",
                "/bin/true",
            ],
            input=EVENT,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(done_claude.returncode, 0, done_claude.stderr)
        payload = json.loads(done_claude.stdout)
        self.assertEqual(payload["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn(
            "wrapper-load-failed",
            payload["hookSpecificOutput"]["permissionDecisionReason"],
        )

        # Antigravity broken import with closed stdout exits 2 instead of silent 0.
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        try:
            done_agy_closed = subprocess.run(
                [
                    sys.executable,
                    str(script_copy),
                    "--client",
                    "antigravity",
                    "--",
                    "/bin/true",
                ],
                input=EVENT.encode(),
                stdout=w_fd,
                stderr=subprocess.PIPE,
                env=env,
                timeout=15,
                check=False,
            )
        finally:
            os.close(w_fd)
        self.assertEqual(done_agy_closed.returncode, 2)


class RunnerInternalHardeningTests(unittest.TestCase):
    def test_main_restores_previous_sigterm_handler(self) -> None:
        def sentinel(_signum: int, _frame: Any) -> None:
            return None

        original = signal.signal(signal.SIGTERM, sentinel)
        try:
            code, _out, _err = _capture_main_fds(["--client", "codex"])
            self.assertEqual(code, 2)
            self.assertIs(signal.getsignal(signal.SIGTERM), sentinel)
        finally:
            signal.signal(signal.SIGTERM, original)

    def test_partial_allow_write_does_not_append_deny_json(self) -> None:
        real_write = os.write
        stdout_writes = 0

        def flaky_write(fd: int, data: Any) -> int:
            nonlocal stdout_writes
            if fd == 1:
                stdout_writes += 1
                if stdout_writes == 1:
                    return real_write(fd, bytes(data)[:5])
                raise OSError(errno.EIO, "simulated write failure")
            return real_write(fd, data)

        with (
            mock.patch.object(RUNNER, "read_event", lambda _fd, _deadline: b"{}"),
            mock.patch.object(
                RUNNER,
                "run_guard",
                lambda _argv, _ev, _left, **_kw: (0, EXPLICIT_ALLOW_BYTES, b""),
            ),
            mock.patch.object(os, "write", flaky_write),
        ):
            code, out, err = _capture_main_fds(
                ["--client", "antigravity", "--", "/bin/true"]
            )
        self.assertEqual(code, 2)
        self.assertEqual(out, '{"dec')
        self.assertNotIn("deny", out)
        self.assertIn("wrapper-write-failed", err)

    def test_late_sigterm_after_complete_allow_write_does_not_append_second_json(
        self,
    ) -> None:
        real_write_bounded = RUNNER.write_bounded

        def write_then_sigterm(
            fd: int,
            data: bytes,
            deadline: float,
            *,
            wrote_flag: list[bool] | None = None,
        ) -> None:
            real_write_bounded(fd, data, deadline, wrote_flag=wrote_flag)
            os.kill(os.getpid(), signal.SIGTERM)

        with (
            mock.patch.object(RUNNER, "read_event", lambda _fd, _deadline: b"{}"),
            mock.patch.object(
                RUNNER,
                "run_guard",
                lambda _argv, _ev, _left, **_kw: (0, EXPLICIT_ALLOW_BYTES, b""),
            ),
            mock.patch.object(RUNNER, "write_bounded", write_then_sigterm),
        ):
            code, out, err = _capture_main_fds(
                ["--client", "antigravity", "--", "/bin/true"]
            )
        self.assertEqual(code, 2)
        # Exactly one valid JSON object (the allow), never a second appended deny JSON.
        self.assertEqual(json.loads(out), {"decision": "allow"})
        self.assertNotIn("deny", out)
        self.assertIn("terminated", err)

    def test_run_guard_selector_error_kills_and_reaps_child(self) -> None:
        spawned: list[subprocess.Popen[bytes]] = []
        real_popen = subprocess.Popen

        def tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            proc: subprocess.Popen[bytes] = real_popen(*args, **kwargs)
            spawned.append(proc)
            return proc

        def broken_selector() -> Any:
            raise OSError(errno.EMFILE, "too many open files")

        with (
            mock.patch.object(subprocess, "Popen", tracking_popen),
            mock.patch.object(selectors, "DefaultSelector", broken_selector),
            self.assertRaisesRegex(OSError, "too many open files"),
        ):
            RUNNER.run_guard(
                [sys.executable, "-c", "import time; time.sleep(60)"], b"{}", 5.0
            )
        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].returncode)
        _wait_pid_dead(spawned[0].pid)

    def test_run_guard_never_calls_kill_group_after_reap(self) -> None:
        events: list[str] = []
        real_kill_group = RUNNER.kill_group
        real_popen = subprocess.Popen

        def spy_kill_group(proc: subprocess.Popen[bytes]) -> None:
            self.assertIsNone(
                proc.returncode, "kill_group must never run after proc has been reaped"
            )
            events.append("kill_group")
            real_kill_group(proc)

        def tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            proc: subprocess.Popen[bytes] = real_popen(*args, **kwargs)
            real_wait = proc.wait

            def spy_wait(timeout: float | None = None) -> int:
                res = real_wait(timeout=timeout)
                events.append("reaped")
                return res

            proc.wait = spy_wait  # type: ignore[method-assign]
            return proc

        with (
            mock.patch.object(RUNNER, "kill_group", spy_kill_group),
            mock.patch.object(subprocess, "Popen", tracking_popen),
        ):
            code, stdout, stderr = RUNNER.run_guard(
                [
                    sys.executable,
                    "-c",
                    f"import sys; sys.stdin.read(); print({json.dumps(EXPLICIT_ALLOW)})",
                ],
                b"{}",
                5.0,
            )
        self.assertEqual((code, stdout, stderr), (0, EXPLICIT_ALLOW_BYTES + b"\n", b""))
        self.assertEqual(events, ["kill_group", "reaped"])

    def test_unexpected_wrapper_exception_denies_without_leaking_details(self) -> None:
        def explode(_fd: int, _deadline: float) -> bytes:
            raise RuntimeError("internal boom")

        with mock.patch.object(RUNNER, "read_event", explode):
            code_agy, out_agy, err_agy = _capture_main_fds(
                ["--client", "antigravity", "--", "/bin/true"]
            )
            code_cdx, out_cdx, err_cdx = _capture_main_fds(
                ["--client", "codex", "--", "/bin/true"]
            )

        self.assertEqual(code_agy, 0)
        self.assertEqual(
            json.loads(out_agy),
            {
                "decision": "deny",
                "reason": "shit fail-closed: denied: wrapper-failed",
            },
        )
        self.assertIn("wrapper-failed", err_agy)
        self.assertNotIn("internal boom", out_agy)
        self.assertNotIn("internal boom", err_agy)

        self.assertEqual(code_cdx, 2)
        self.assertEqual(out_cdx, "")
        self.assertIn("wrapper-failed", err_cdx)
        self.assertNotIn("internal boom", err_cdx)


if __name__ == "__main__":
    unittest.main()
