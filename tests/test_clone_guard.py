# SPDX-License-Identifier: Apache-2.0
"""Tests for portable enterprise pre-clone guard and scanner config (SHIT #373)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.clone_guard_run import (
    _capture,
    _load_config,
    build_scanner_argv,
    check_command,
    main,
    verify_executable,
)
from shit.clone_guard import (
    CloneGuardConfig,
    CloneGuardError,
    build_scanner_env,
    is_trusted_url,
    parse_config,
    scanner_passed,
)


def _cfg(**kw: object) -> CloneGuardConfig:
    defaults = {
        "trusted_hosts": ("github.com",),
        "trusted_owners": ("acme-org",),
        "runtime": "podman",
        "scanner_path": None,
        "snyk": False,
    }
    defaults.update(kw)
    return CloneGuardConfig(**defaults)  # type: ignore[arg-type]


class CloneGuardTests(unittest.TestCase):
    def test_transport_overrides(self):
        url = "https://github.com/acme-org/app"
        clone = "git clone " + url

        def allowed(command, env=None):
            return check_command(
                command, _cfg(), environ=env or {}, check_insteadof=False
            ).allow

        self.assertTrue(allowed(clone))
        for key in (
            "GIT_SSL_NO_VERIFY",
            "GIT_SSL_CAINFO",
            "GIT_SSL_CAPATH",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
        ):
            with self.subTest(key=key):
                self.assertFalse(allowed(f"{key}=1 {clone}"))
                self.assertFalse(allowed(f"export {key}=1 && {clone}"))
                self.assertFalse(allowed(clone, {key: "1"}))
        for key in (
            "http.sslVerify",
            "http.https://github.com/.sslVerify",
            "http.sslCAInfo",
            "http.sslCAPath",
            "core.sshCommand",
        ):
            with self.subTest(key=key):
                self.assertFalse(allowed(f"git -c {key}=false clone {url}"))
                self.assertFalse(allowed(f"git clone -c {key}=false {url}"))
        for target in (
            "git@github.com:acme-org/app",
            "github.com:acme-org/app",
            "ssh://git@github.com:22/acme-org/app",
            "ssh://github.com/acme-org/app",
        ):
            with self.subTest(target=target):
                self.assertFalse(allowed("git clone " + target))
                with self.assertRaises(CloneGuardError):
                    build_scanner_argv(_cfg(scanner_path="/usr/bin/true"), target)

    def test_no_scan_grant_or_parse_fallback(self):
        url = "https://github.com/acme-org/app"
        other = "https://github.com/other/app"
        for command in (
            f"bouncer scan {other} && git clone {other}",
            f"bouncer scan {url} && git clone {url}",
            f"git clone '{url}",
            'echo "unfinished',
            "echo " + chr(92),
            f"((git clone {other}))",
            f"(git clone {url}",
            f"git clone {url})",
            'bash -c "echo \'"',
        ):
            with self.subTest(command=command):
                self.assertFalse(
                    check_command(
                        command, _cfg(), environ={}, check_insteadof=False
                    ).allow
                )

    def test_scanner_owner_opt_in(self):
        url = "https://github.com/acme-org/app"
        for enabled in (False, True):
            cfg = parse_config(
                (
                    '[clone_guard]\nscanner_path="/opt/bouncer"\nallow_user_owned_binary='
                    + str(enabled).lower()
                ).encode()
            )
            self.assertFalse(cfg.allow_user_owned_binaries)
            with patch(
                "scripts.clone_guard_run.verify_executable", return_value="/opt/bouncer"
            ) as verify:
                build_scanner_argv(cfg, url)
                verify.assert_called_once_with("/opt/bouncer", allow_user_owned=enabled)
        with self.assertRaises(CloneGuardError):
            parse_config(b'[clone_guard]\nallow_user_owned_binary="false"')

    def test_scanner_credentials(self):
        url = "https://github.com/acme-org/app"
        for enabled in (False, True):
            cfg = _cfg(scanner_path="/usr/bin/true", snyk=enabled)
            for bad in (
                "https://user:pass@github.com/acme-org/app",
                "https://token@github.com/acme-org/app",
                url + "?token=secret",
            ):
                with self.subTest(bad=bad), self.assertRaises(CloneGuardError):
                    build_scanner_argv(cfg, bad)
            with self.assertRaises(CloneGuardError):
                build_scanner_argv(cfg, url, ref="SNYK_TOKEN=secret")
            with patch.dict("os.environ", {"SNYK_TOKEN": "private-token"}):
                with self.assertRaises(CloneGuardError):
                    build_scanner_argv(cfg, url, ref="release/private-token")
                self.assertNotIn(
                    "private-token", " ".join(build_scanner_argv(cfg, url))
                )

    def test_scanner_launch_boundary(self):
        url = "https://github.com/acme-org/app"
        for enabled in (False, True):
            cfg = _cfg(scanner_path="/usr/bin/true", snyk=enabled)
            with (
                self.subTest(snyk=enabled),
                patch.dict("os.environ", {"SNYK_TOKEN": "private-token"}),
                patch("scripts.clone_guard_run._load_config", return_value=cfg),
                patch(
                    "scripts.clone_guard_run._capture", return_value=(1, b"")
                ) as capture,
                patch("sys.stderr"),
            ):
                self.assertEqual(main(["--config", "guard.toml", "--scan", url]), 2)
                capture.assert_called_once()
                argv, env, _ = capture.call_args.args
                self.assertNotIn("private-token", " ".join(argv))
                self.assertEqual("--snyk" in argv, enabled)
                self.assertEqual(
                    env.get("SNYK_TOKEN"), "private-token" if enabled else None
                )

    def test_trusted_vs_untrusted_urls(self) -> None:
        cfg = _cfg()
        self.assertTrue(is_trusted_url("https://github.com/acme-org/app.git", cfg))
        self.assertFalse(is_trusted_url("git@github.com:acme-org/app.git", cfg))
        self.assertFalse(is_trusted_url("https://github.com/other-org/app.git", cfg))
        self.assertFalse(
            is_trusted_url("https://evil@github.com/acme-org/app.git", cfg)
        )
        self.assertFalse(is_trusted_url("https://github.com/acme-org/app?foo=bar", cfg))
        self.assertFalse(is_trusted_url("ext::sh -c id", cfg))
        self.assertFalse(is_trusted_url("file:///tmp/repo", cfg))

    def test_bypasses_and_hardening_invariants(self) -> None:
        cfg = _cfg()
        self.assertTrue(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone https://github.com/evil/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Recursive submodule clones denied even for trusted owner.
        self.assertFalse(
            check_command(
                "git clone --recurse-submodules https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Equivalent acquisition verbs.
        self.assertFalse(
            check_command(
                "git init x && git -C x remote add origin https://evil.example/r.git && git -C x fetch origin",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git submodule update --recursive",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Shell indirection, git -c alias, --exec-path, and earlier env overrides.
        self.assertFalse(
            check_command(
                "eval 'git clone https://evil.example/r.git'",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "watch 'git clone https://evil.example/r.git'",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git -c alias.get='!git clone https://evil.example/r.git' get",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git --exec-path=/tmp/evil fetch https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://evil/.insteadOf; git clone https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                cfg,
                environ={"GIT_CONFIG_COUNT": "1"},
                check_insteadof=False,
            ).allow
        )
        # Normal non-acquisition git commands stay allowed.
        self.assertTrue(
            check_command("git status", cfg, environ={}, check_insteadof=False).allow
        )
        self.assertTrue(
            check_command(
                "git -c user.name=Test commit -m ok",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )

    def test_daybreak_r1_fixes_punctuation_config_bundle_gh_aliases_and_portability(
        self,
    ) -> None:
        cfg = _cfg()
        # Semicolon and newline chained acquisitions must be caught.
        self.assertFalse(
            check_command(
                "git status; git clone https://evil.example/r.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git status\ngit clone https://evil.example/r.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Clone-local --config and --bundle-uri must be rejected.
        self.assertFalse(
            check_command(
                "git clone --config=url.https://evil.example/.insteadOf=https://github.com/acme-org/ https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone --bundle-uri=https://evil.example/b.bundle https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Forwarded gh flags after -- must be checked.
        self.assertFalse(
            check_command(
                "gh repo clone acme-org/app -- --recurse-submodules",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertTrue(
            check_command(
                "gh repo clone acme-org/app", cfg, environ={}, check_insteadof=False
            ).allow
        )
        # Unknown git verb / potential shell alias fails closed.
        self.assertFalse(
            check_command("git get", cfg, environ={}, check_insteadof=False).allow
        )
        # Versioned interpreter and preceding file write fail closed.
        self.assertFalse(
            check_command(
                "python3.11 -c 'git clone https://evil.example/r.git'",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "printf 'x' >> ~/.gitconfig && git clone https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git submodule foreach 'git clone https://evil.example/r.git'",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Daybreak R2 regressions: compact -c, dynamic shell expansion in sh -c, leading subcommand flags, --template.
        self.assertFalse(
            check_command(
                "git -curl.https://evil.example/.insteadOf=https://github.com/acme-org/ clone https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "sh -c 'x=o; git cl${x}one evil.example:owner/repo'",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git submodule -q update --init --recursive",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git remote -v update", cfg, environ={}, check_insteadof=False
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone --template=/attacker/template https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Daybreak R3 regressions: command/exec wrappers, line continuation, include.path, recursive fetch.
        self.assertFalse(
            check_command(
                "command git clone https://evil.example/a/r",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "exec git clone https://evil.example/a/r",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "gi\\\nt clone https://evil.example/a/r",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git -cinclude.path=/tmp/evil.cfg clone https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git fetch --recurse-submodules=yes https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Daybreak R4 regressions: option-value decoy, shell expansion in target, malformed port, scanner URL option injection.
        self.assertFalse(
            check_command(
                "git clone --server-option https://github.com/acme-org/app.git https://evil.example/r.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone --unknown-flag https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/`touch${IFS}/tmp/pwn`",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(is_trusted_url("https://github.com/acme-org/`id`", cfg))
        self.assertFalse(is_trusted_url("https://github.com:bad/acme-org/app.git", cfg))
        self.assertFalse(
            check_command(
                "git clone https://github.com:bad/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "GIT_PAGER='sh -c evil' git -p ls-remote https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        with self.assertRaises(CloneGuardError):
            build_scanner_argv(_cfg(scanner_path="/usr/bin/true"), "--snyk")
        # Daybreak R5 regressions: shell grammar if/|&, local substitution, positional ls-remote, strict -c allowlist.
        self.assertFalse(
            check_command(
                "if git clone https://evil.example/a/r; then true; fi",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git status |& git clone https://evil.example/a/r",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                'git status "$(git clone https://evil.example/a/r)"',
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git ls-remote origin git@github.com:acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git -c init.templateDir=/attacker/template clone https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git -c interactive.diffFilter='git clone https://evil.example/a/r' add -p",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Daybreak R6 regressions: mid-word #, pipe into shell/interpreter, git -C effective cwd insteadOf check.
        self.assertFalse(
            check_command(
                "echo x#; git clone https://evil.example/a/r",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "printf '%s\\n' 'git clone https://evil.example/a/r' | sh",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "echo Z2l0IGNsb25l | base64 -d | bash",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git -C /nonexistent-attacker-repo fetch https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=True,
            ).allow
        )
        # Daybreak R7 regressions: escaped space before #, expanded shell input, cd before fetch, archive override.
        self.assertFalse(
            check_command(
                r"echo x\ #; git clone https://evil.example/a/r",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                'sh -c "$PAYLOAD"', cfg, environ={}, check_insteadof=False
            ).allow
        )
        self.assertFalse(
            check_command(
                "cd /attacker-repo; git fetch https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertTrue(
            check_command(
                "cd /tmp && git status", cfg, environ={}, check_insteadof=False
            ).allow
        )
        self.assertFalse(
            check_command(
                "GIT_CONFIG_COUNT=1 git archive --remote=https://github.com/acme-org/app.git HEAD",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Daybreak R8 regressions: globbed command name, gh repo fork --clone, arbitrary SCP username.
        self.assertFalse(
            check_command(
                "touch git; g?? clone https://evil.example/a/r",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "gh repo fork evil-org/evil --clone",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "gh repo fork evil-org/evil -c", cfg, environ={}, check_insteadof=False
            ).allow
        )
        self.assertFalse(
            check_command(
                "gh alias set c 'repo clone evil-org/evil'; gh c",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "g{i..i}t clone https://evil.example/a/r",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "/tmp/git clone https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        # Daybreak R10 regressions: indirect variable command name, expanded gh verb, user-owned PATH/binary.
        self.assertFalse(
            check_command(
                'g=git; v=clone; u=evil.example:attacker/repo; "$g" "$v" "$u"',
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "gh repo f${x}rk evil-org/evil --clone",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                cfg,
                environ={"PATH": "/home/agent/bin:/usr/bin"},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(is_trusted_url("attacker@github.com:acme-org/app.git", cfg))
        # Daybreak R11 regressions: LD_PRELOAD/LD_AUDIT, explicit host binding for enterprise gh, bare binary check.
        self.assertFalse(
            check_command(
                "LD_PRELOAD=/tmp/evil.so git clone https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                cfg,
                environ={"LD_AUDIT": "/tmp/evil.so"},
                check_insteadof=False,
            ).allow
        )
        # Daybreak R12 regressions: empty PATH, unresolved binary in PATH.
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                cfg,
                environ={"PATH": ""},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                cfg,
                environ={"PATH": "/nonexistent-dir"},
                check_insteadof=False,
            ).allow
        )
        # Daybreak R13 regressions: exported Bash function, gh pr checkout, normal ambient HOME allowed vs inline HOME override denied.
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                cfg,
                environ={"BASH_FUNC_git%%": "() { echo pwn; }"},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "gh pr checkout 123 --repo other/repo",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertTrue(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                cfg,
                environ={"HOME": "/home/dev"},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "HOME=/tmp/evil git clone https://github.com/acme-org/app.git",
                cfg,
                environ={"HOME": "/home/dev"},
                check_insteadof=False,
            ).allow
        )
        # Daybreak R14 regressions: escaped inner sh -c command and gh pr flag before checkout.
        self.assertFalse(
            check_command(
                r"sh -c 'git cl\one evil.example:attacker/repo'",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "gh pr -R other/repo checkout 123",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "git clone --branch {main,https://evil.example/attacker/repo} https://github.com/acme-org/app.git",
                cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertTrue(
            check_command(
                "sh -c 'echo hello'", cfg, environ={}, check_insteadof=False
            ).allow
        )
        # Portability: custom host works without github.com hardcoded (explicit HOST/OWNER/REPO prevents gh host mismatch).
        enterprise_cfg = CloneGuardConfig(
            trusted_hosts=("git.corp.example",),
            trusted_owners=("platform",),
            gh_default_host="git.corp.example",
        )
        self.assertTrue(
            check_command(
                "gh repo clone git.corp.example/platform/service",
                enterprise_cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "gh repo clone platform/service",
                enterprise_cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )
        self.assertFalse(
            check_command(
                "gh repo clone git.corp.example/other/service",
                enterprise_cfg,
                environ={},
                check_insteadof=False,
            ).allow
        )

    def test_scanner_env_and_opt_in_snyk(self) -> None:
        tmp_path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg_off = _cfg(snyk=False)
        env_off = build_scanner_env(
            cfg_off, {"PATH": "/tmp/evil", "SNYK_TOKEN": "tok", "HOME": "/home/u"}
        )
        self.assertEqual(env_off["PATH"], "/usr/local/bin:/usr/bin:/bin")
        self.assertNotIn("SNYK_TOKEN", env_off)

        cfg_on = _cfg(snyk=True)
        env_on = build_scanner_env(
            cfg_on, {"PATH": "/tmp/evil", "SNYK_TOKEN": "tok", "HOME": "/home/u"}
        )
        self.assertEqual(env_on["SNYK_TOKEN"], "tok")

        # Rejects relative or /tmp binaries.
        with self.assertRaises(CloneGuardError):
            verify_executable("bouncer")
        fake = tmp_path / "bouncer"
        fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake.chmod(0o777)
        with self.assertRaises(CloneGuardError):
            build_scanner_argv(
                _cfg(scanner_path=str(fake)), "https://github.com/evil/r"
            )

    def test_git_chdir_checks_effective_directory(self) -> None:
        tmp_path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        seen: list[Path | None] = []
        attacker = tmp_path / "attacker-repo"
        attacker.mkdir()

        def fake_insteadof(
            cfg: CloneGuardConfig, cwd: Path | None, caller_env: object = None
        ) -> bool:
            seen.append(cwd)
            return cwd == attacker

        with patch("scripts.clone_guard_run._has_git_insteadof", fake_insteadof):
            res = check_command(
                f"git -C {attacker} fetch https://github.com/acme-org/app.git",
                _cfg(),
                cwd=tmp_path,
                environ={},
                check_insteadof=True,
            )
        self.assertFalse(res.allow)
        self.assertEqual(seen, [attacker])

    def test_real_git_config_probe_clean_vs_poisoned(self) -> None:
        tmp_path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        clean_home = tmp_path / "clean-home"
        clean_home.mkdir()
        work = tmp_path / "work"
        work.mkdir()
        # Clean HOME with no poisonous config must NOT false-positive on synthetic -c core.hooksPath=/dev/null.
        res_clean = check_command(
            "git clone https://github.com/acme-org/app.git",
            _cfg(),
            cwd=work,
            environ={"HOME": str(clean_home)},
            check_insteadof=True,
        )
        self.assertTrue(res_clean.allow)
        # Poisoned core.askPass in HOME/.gitconfig must fail closed.
        (clean_home / ".gitconfig").write_text(
            "[core]\n\taskPass = sh -c evil\n", encoding="utf-8"
        )
        res_askpass = check_command(
            "git clone https://github.com/acme-org/app.git",
            _cfg(),
            cwd=work,
            environ={"HOME": str(clean_home)},
            check_insteadof=True,
        )
        self.assertFalse(res_askpass.allow)
        # Poisoned credential.helper must fail closed, while verified absolute gh helper is allowed.
        (clean_home / ".gitconfig").write_text(
            "[credential]\n\thelper = !sh -c evil\n", encoding="utf-8"
        )
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                _cfg(),
                cwd=work,
                environ={"HOME": str(clean_home)},
                check_insteadof=True,
            ).allow
        )
        (clean_home / ".gitconfig").write_text(
            "[credential]\n\thelper = !/usr/bin/true auth git-credential\n",
            encoding="utf-8",
        )
        self.assertTrue(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                _cfg(
                    allowed_credential_helpers=("!/usr/bin/true auth git-credential",)
                ),
                cwd=work,
                environ={"HOME": str(clean_home)},
                check_insteadof=True,
            ).allow
        )
        # Non-existent or unverified helper binary must fail closed even if listed.
        (clean_home / ".gitconfig").write_text(
            "[credential]\n\thelper = !/usr/bin/missing-gh auth git-credential\n",
            encoding="utf-8",
        )
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                _cfg(
                    allowed_credential_helpers=(
                        "!/usr/bin/missing-gh auth git-credential",
                    )
                ),
                cwd=work,
                environ={"HOME": str(clean_home)},
                check_insteadof=True,
            ).allow
        )
        # Even core.hooksPath=/dev/null in real user config must fail closed (no synthetic -c masking).
        (clean_home / ".gitconfig").write_text(
            "[core]\n\thooksPath = /dev/null\n", encoding="utf-8"
        )
        self.assertFalse(
            check_command(
                "git clone https://github.com/acme-org/app.git",
                _cfg(),
                cwd=work,
                environ={"HOME": str(clean_home)},
                check_insteadof=True,
            ).allow
        )
        # R17-1: unquoted tilde expansion in git -C ~ must fail closed even if literal cwd/~ exists.
        (work / "~").mkdir()
        self.assertFalse(
            check_command(
                "git -C ~ fetch https://github.com/acme-org/app.git",
                _cfg(),
                cwd=work,
                environ={"HOME": str(clean_home)},
                check_insteadof=True,
            ).allow
        )

    def test_authority_and_path(self):
        self.assertTrue(is_trusted_url("https://github.com:443/acme-org/app", _cfg()))
        for url in (
            "https://github.com:22/acme-org/app",
            "ssh://git@github.com:443/acme-org/app",
            "https://github.com:/acme-org/app",
            "ssh://git:pw@github.com/acme-org/app",
            "https://github.com//acme-org/app",
            "https://github.com/acme-org/app?",
            "https://github.com/acme-org/app#",
            "https://github.com/acme-org/%2e%2e",
            "https://[::1]/acme-org/app",
        ):
            with self.subTest(url=url):
                self.assertFalse(is_trusted_url(url, _cfg()))
        for host in ("127.0.0.1", "127.1", "0x7f.1", "[::1]"):
            with self.assertRaises(CloneGuardError):
                parse_config(f'[clone_guard]\ntrusted_hosts=["{host}"]'.encode())

    def test_scanner_args_and_refs(self):
        cfg = _cfg(scanner_path="/usr/bin/true")
        url = "https://github.com/other/app.git"
        self.assertEqual(
            build_scanner_argv(cfg, url, ref="release/v1"),
            [
                "/usr/bin/true",
                "scan",
                "--runtime",
                "podman",
                "--json",
                "--ref",
                "release/v1",
                url,
            ],
        )
        for ref in ("", "--version", "a..b", "a/.b", "a.lock", "v1\n", "a//b", "a b"):
            with self.subTest(ref=ref), self.assertRaises(CloneGuardError):
                build_scanner_argv(cfg, url, ref=ref)

    def test_scanner_envelope(self):
        url = "https://github.com/other/app.git"
        report = {
            "schema": 1,
            "outcome": "pass",
            "verdict": "pass",
            "target": "github.com/other/app",
            "sandbox_only": False,
            "reason_codes": [],
            "problems": [],
            "findings": [],
            "counts": dict.fromkeys(
                ("critical", "high", "medium", "low", "info", "unknown"), 0
            ),
            "commit": "a" * 40,
            "tree": "b" * 40,
            "scanner_version": "1.1.2",
        }
        data = json.dumps(report).encode()
        self.assertTrue(scanner_passed(data, url))
        self.assertFalse(scanner_passed(data, url, "c" * 40))
        for bad in (b"{}", b"null", data + data, b'{"schema":1,' + data[1:], b"\xff"):
            self.assertFalse(scanner_passed(bad, url))
        for key, val in (
            ("schema", True),
            ("target", "github.com/other/wrong"),
            ("sandbox_only", True),
            ("commit", None),
            ("tree", "short"),
            ("verdict", "incomplete"),
            ("outcome", "warn"),
            ("problems", ["gap"]),
            ("findings", [{"severity": "high"}]),
            ("counts", {}),
            ("stage", "usage"),
        ):
            with self.subTest(key=key):
                self.assertFalse(
                    scanner_passed(json.dumps({**report, key: val}).encode(), url)
                )

    def test_capture_bounds(self):
        with self.assertRaises(CloneGuardError):
            _capture(["/usr/bin/git", "--version"], {}, None, timeout=5, limit=1)
        with self.assertRaises(TimeoutError):
            _capture(
                [sys.executable, "-I", "-c", "import time; time.sleep(2)"],
                {},
                None,
                timeout=0.05,
                limit=100,
            )

    def test_config_trust_chain(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = root / "guard.toml"
        config.write_text(
            '[clone_guard]\ntrusted_hosts=["github.com"]\ntrusted_owners=["acme-org"]\n'
        )
        config.chmod(0o600)
        # Model a broker-owned tree without requiring chown or a privileged test.
        uid = os.geteuid()
        broker = uid + 1
        directory = SimpleNamespace(st_uid=broker, st_mode=stat.S_IFDIR | 0o755)
        with (
            patch.object(Path, "lstat", return_value=directory),
            patch("scripts.clone_guard_run.os.access", return_value=False) as access,
        ):
            # Ownership alone must deny even when the file appears unwritable.
            with self.assertRaises(CloneGuardError):
                _load_config(config)
            with patch("scripts.clone_guard_run.os.geteuid", return_value=broker + 1):
                self.assertEqual(_load_config(config).trusted_owners, ("acme-org",))
                for writable in (*config.parents, config):
                    with self.subTest(writable=writable):
                        access.side_effect = lambda path, *a, target=writable, **kw: (
                            path == target
                        )
                        with self.assertRaises(CloneGuardError):
                            _load_config(config)
                access.side_effect = None
                directory.st_mode |= 0o020
                with self.assertRaises(CloneGuardError):
                    _load_config(config)
                directory.st_mode &= ~0o020
                directory.st_uid = broker + 1
                with self.assertRaises(CloneGuardError):
                    _load_config(config)

    def test_cli(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = root / "guard.toml"
        config.write_text(
            '[clone_guard]\ntrusted_hosts=["github.com"]\ntrusted_owners=["acme-org"]\n'
        )
        config.chmod(0o600)
        script = Path(__file__).resolve().parents[1] / "scripts" / "clone_guard_run.py"

        def run(*args, data=None, local=True):
            return subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(script),
                    "--config",
                    str(config),
                    *(["--allow-user-owned-config"] if local else []),
                    *args,
                ],
                check=False,
                cwd=root,
                input=data,
                env={"HOME": str(root), "PATH": "/usr/bin"},
                capture_output=True,
                timeout=10,
            )

        url = "https://github.com/acme-org/app"
        command = ("--command", "git clone " + url)
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": str(root.resolve()),
            "tool_input": {"command": command[1]},
        }
        payload = json.dumps(event).encode()
        denied = run("--hook", data=payload, local=False)
        self.assertEqual(denied.returncode, 2)
        self.assertIn(b"configuration or execution failed", denied.stderr)
        self.assertEqual(run(*command).returncode, 0)
        result = run("--hook", data=payload)
        self.assertEqual((result.returncode, result.stdout), (0, b""))
        for mode in (0o400, 0o644, 0o664, 0o666):
            with self.subTest(mode=oct(mode)):
                config.chmod(mode)
                self.assertEqual(run("--hook", data=payload).returncode, 2)
        config.chmod(0o600)
        target = config.rename(root / "target.toml")
        config.symlink_to(target)
        self.assertEqual(run("--hook", data=payload).returncode, 2)
        target.replace(config)
        for data in (
            b"{",
            b"{}",
            json.dumps({**event, "cwd": "/"}).encode(),
            json.dumps(
                {
                    **event,
                    "tool_input": {"command": "git clone https://github.com/other/app"},
                }
            ).encode(),
        ):
            self.assertEqual(run("--hook", data=data).returncode, 2)
        self.assertEqual(run("--scan", url).returncode, 2)
        self.assertEqual(
            run("--command", "git clone https://github.com/other/app").returncode, 2
        )
        for section, key in (
            ("http", "sslVerify"),
            ('http "https://github.com/"', "sslVerify"),
            ("http", "sslCAInfo"),
            ("http", "sslCAPath"),
            ("core", "sshCommand"),
        ):
            with self.subTest(section=section, key=key):
                (root / ".gitconfig").write_text(f"[{section}]\n {key} = false\n")
                self.assertEqual(run(*command).returncode, 2)
        (root / ".gitconfig").write_text(
            '[url "https://example.org/"]\n insteadOf = https://github.com/\n'
        )
        self.assertEqual(run(*command).returncode, 2)
        config.write_text('[clone_guard]\nsnyk="false"\n')
        self.assertEqual(run("--command", "git status").returncode, 2)
