# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib unit tests for brokered shit-ssh onboarding and troubleshooting runner (SHIT#476)."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401

from shit.approval_leases import LeaseStore
from shit.lease_signer import LeaseSigner
from shit_ssh import cli, config, keys, probes


class _FakeSigner(LeaseSigner):
    """In-memory deterministic signer for testing LeaseStore integration with ssh-write:<alias>."""

    @property
    def metadata(self) -> dict[str, str]:
        return {"type": "test-signer", "principal": "ops"}

    def sign(self, digest: bytes) -> str:
        return "sig:" + digest.hex()

    def verify(self, digest: bytes, signature: str) -> bool:
        return signature == "sig:" + digest.hex()


class _FakeTty(io.StringIO):
    def isatty(self) -> bool:
        return True


def _make_fake_exec(directory: Path, name: str, body: str) -> Path:
    script = directory / name
    script.write_text(f"#!/usr/bin/env python3\n{body}\n", encoding="utf-8")
    os.chmod(script, stat.S_IRWXU)
    return script


class SshTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, stat.S_IRWXU)

        self.cfg_dir = self.root / "cfg"
        self.cfg_dir.mkdir(mode=stat.S_IRWXU)
        os.chmod(self.cfg_dir, stat.S_IRWXU)
        self.cfg_path = self.cfg_dir / "ssh-targets.json"

        self.keys_dir = self.root / "keys"
        self.keys_dir.mkdir(mode=stat.S_IRWXU)
        os.chmod(self.keys_dir, stat.S_IRWXU)

        self.audit_dir = self.root / "state"
        self.audit_dir.mkdir(mode=stat.S_IRWXU)
        os.chmod(self.audit_dir, stat.S_IRWXU)
        self.audit_path = self.audit_dir / "ssh-audit.jsonl"

        self.known_hosts = self.cfg_dir / "ssh-known-hosts"
        self.known_hosts.write_text(
            "host ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n", encoding="utf-8"
        )
        os.chmod(self.known_hosts, stat.S_IRUSR | stat.S_IWUSR)

        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir(mode=stat.S_IRWXU)
        os.chmod(self.bin_dir, stat.S_IRWXU)

    def make_key_file(
        self, name: str = "dedicated-key", mode: int = stat.S_IRUSR | stat.S_IWUSR
    ) -> Path:
        key = self.keys_dir / name
        key.write_text("FAKE-PRIVATE-KEY-MATERIAL\n", encoding="utf-8")
        os.chmod(key, mode)
        pub = Path(f"{key}.pub")
        pub.write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestPub shit-test\n", encoding="utf-8"
        )
        os.chmod(pub, stat.S_IRUSR | stat.S_IWUSR)
        return key

    def make_fake_keygen(self, log_file: Path) -> Path:
        return _make_fake_exec(
            self.bin_dir,
            "fake-ssh-keygen",
            f"""
import json, os, sys
argv = sys.argv[1:]
with open({str(log_file)!r}, "w", encoding="utf-8") as fh:
    json.dump({{"argv": argv, "ssh_auth_sock": os.environ.get("SSH_AUTH_SOCK")}}, fh)
out_idx = argv.index("-f") + 1
key_path = argv[out_idx]
with open(key_path, "w", encoding="utf-8") as fh:
    fh.write("GENERATED-PRIVATE-KEY\\n")
with open(key_path + ".pub", "w", encoding="utf-8") as fh:
    fh.write("sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5 shit-alias\\n")
""",
        )

    def make_fake_ssh(
        self,
        log_file: Path,
        *,
        stdout_text: str = "up 10 days\n",
        stderr_text: str = "",
        returncode: int = 0,
        sleep_seconds: float = 0.0,
    ) -> Path:
        return _make_fake_exec(
            self.bin_dir,
            "fake-ssh",
            f"""
import json, os, sys, time
if {sleep_seconds!r} > 0:
    time.sleep({sleep_seconds!r})
with open({str(log_file)!r}, "w", encoding="utf-8") as fh:
    json.dump({{
        "argv": sys.argv[1:],
        "ssh_auth_sock": os.environ.get("SSH_AUTH_SOCK"),
        "ssh_agent_pid": os.environ.get("SSH_AGENT_PID"),
    }}, fh)
sys.stdout.write({stdout_text!r})
sys.stderr.write({stderr_text!r})
raise SystemExit({returncode!r})
""",
        )


class TestKeyOnboardingAndInit(SshTestBase):
    def test_fido2_sk_init_interactive_prompt_and_remote_setup(self) -> None:
        log_file = self.root / "keygen.json"
        fake_keygen = self.make_fake_keygen(log_file)
        key_path = self.keys_dir / "shit-app-prod"
        out, err, fake_in = io.StringIO(), _FakeTty(), _FakeTty()

        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": "/tmp/fake-agent.sock"}):
            rc = cli.main(
                [
                    "--config",
                    str(self.cfg_path),
                    "--audit-log",
                    str(self.audit_path),
                    "init",
                    "app-prod",
                    "--host",
                    "10.0.0.10",
                    "--key-mode",
                    "fido2-sk",
                    "--key-path",
                    str(key_path),
                    "--known-hosts",
                    str(self.known_hosts),
                    "--resident",
                ],
                stdout=out,
                stderr=err,
                stdin=fake_in,
                ssh_keygen_bin=str(fake_keygen),
            )

        self.assertEqual(rc, 0, err.getvalue())
        self.assertIn(keys.FIDO2_PRESENCE_PROMPT, err.getvalue())
        recorded = json.loads(log_file.read_text(encoding="utf-8"))
        self.assertIsNone(recorded["ssh_auth_sock"])
        self.assertEqual(
            recorded["argv"],
            [
                "-t",
                "ed25519-sk",
                "-O",
                "verify-required",
                "-O",
                "application=ssh:shit-app-prod",
                "-O",
                "resident",
                "-f",
                str(key_path),
                "-C",
                "shit-app-prod",
            ],
        )
        self.assertEqual(
            stat.S_IMODE(key_path.lstat().st_mode), stat.S_IRUSR | stat.S_IWUSR
        )
        self.assertEqual(
            stat.S_IMODE(self.cfg_path.lstat().st_mode), stat.S_IRUSR | stat.S_IWUSR
        )

        rendered = out.getvalue()
        self.assertIn("ops-diag", rendered)
        self.assertIn("ssh -t host 'sudo useradd", rendered)
        self.assertIn(
            'restrict,no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty,command="/usr/local/libexec/shit-ro-dispatch"',
            rendered,
        )
        self.assertIn("sudo userdel -r ops-diag", rendered)
        self.assertIn("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", rendered)
        self.assertNotIn("10.0.0.10", rendered)

    def test_fido2_sk_fails_fast_non_interactive(self) -> None:
        log_file = self.root / "keygen.json"
        fake_keygen = self.make_fake_keygen(log_file)
        out, err = io.StringIO(), io.StringIO()

        rc = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "--non-interactive",
                "init",
                "app-prod",
                "--host",
                "host",
                "--key-mode",
                "fido2-sk",
                "--key-path",
                str(self.keys_dir / "shit-app-prod"),
                "--known-hosts",
                str(self.known_hosts),
            ],
            stdout=out,
            stderr=err,
            stdin=io.StringIO(),
            ssh_keygen_bin=str(fake_keygen),
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("interactive terminal", err.getvalue())
        self.assertFalse(log_file.exists())

    def test_local_ed25519_key_generation_and_git_repo_rejection(self) -> None:
        log_file = self.root / "keygen.json"
        fake_keygen = self.make_fake_keygen(log_file)
        key_path = self.keys_dir / "shit-local"
        out, err = io.StringIO(), io.StringIO()

        rc = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "--non-interactive",
                "init",
                "local-box",
                "--host",
                "host",
                "--key-mode",
                "local-ed25519",
                "--key-path",
                str(key_path),
                "--known-hosts",
                str(self.known_hosts),
                "--unencrypted-local-key",
            ],
            stdout=out,
            stderr=err,
            stdin=io.StringIO(),
            ssh_keygen_bin=str(fake_keygen),
        )
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(
            stat.S_IMODE(key_path.lstat().st_mode), stat.S_IRUSR | stat.S_IWUSR
        )

        # Reject key path inside a Git repository
        fake_repo = self.root / "repo"
        fake_repo.mkdir(mode=stat.S_IRWXU)
        (fake_repo / ".git").mkdir(mode=stat.S_IRWXU)
        err2 = io.StringIO()
        rc2 = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "--non-interactive",
                "init",
                "in-repo",
                "--host",
                "host",
                "--key-mode",
                "local-ed25519",
                "--key-path",
                str(fake_repo / "key"),
                "--known-hosts",
                str(self.known_hosts),
                "--unencrypted-local-key",
            ],
            stdout=io.StringIO(),
            stderr=err2,
            stdin=io.StringIO(),
            ssh_keygen_bin=str(fake_keygen),
        )
        self.assertNotEqual(rc2, 0)
        self.assertIn("outside any Git repository", err2.getvalue())

    def test_explicit_local_rejects_missing_symlink_loose_perms_and_personal_id(
        self,
    ) -> None:
        # Missing --key-path (no silent ~/.ssh/id_* discovery)
        err = io.StringIO()
        rc = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "init",
                "no-key",
                "--host",
                "host",
                "--key-mode",
                "explicit-local",
                "--known-hosts",
                str(self.known_hosts),
            ],
            stdout=io.StringIO(),
            stderr=err,
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("silent ~/.ssh/id_* discovery is disabled", err.getvalue())

        # Symlink key rejected
        real_key = self.make_key_file("real-key")
        sym_key = self.keys_dir / "sym-key"
        os.symlink(real_key, sym_key)
        with self.assertRaisesRegex(config.SshConfigError, "symlink"):
            keys.validate_existing_key_path(sym_key)

        # Loose permissions (0644) rejected
        loose_key = self.make_key_file(
            "loose-key", mode=stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH
        )
        with self.assertRaisesRegex(config.SshConfigError, "permissive"):
            keys.validate_existing_key_path(loose_key)

        # Hardlink rejected
        hl_key = self.keys_dir / "hardlink-key"
        os.link(real_key, hl_key)
        with self.assertRaisesRegex(config.SshConfigError, "hardlinks"):
            keys.validate_existing_key_path(hl_key)
        hl_key.unlink()

        # Personal ~/.ssh/id_ed25519 rejected
        personal_path = Path.home() / ".ssh" / "id_ed25519"
        with self.assertRaisesRegex(keys.KeyErrorPolicy, "shared personal"):
            keys.validate_existing_key_path(personal_path)

        # Valid explicit-local succeeds
        out = io.StringIO()
        rc_ok = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "init",
                "valid-explicit",
                "--host",
                "host",
                "--key-mode",
                "explicit-local",
                "--key-path",
                str(real_key),
                "--known-hosts",
                str(self.known_hosts),
            ],
            stdout=out,
            stderr=io.StringIO(),
        )
        self.assertEqual(rc_ok, 0)


class TestRunnerProbesDlpAndAudit(SshTestBase):
    def _save_target(
        self,
        alias: str = "box1",
        *,
        key_mode: str = "explicit-local",
        access_mode: str = "read-only",
        data_class: str = "private",
        timeout_seconds: int = 30,
        lease_config_path: Path | None = None,
        allowed_units: tuple[str, ...] = (),
    ) -> config.SshTarget:
        key_path = self.make_key_file(f"key-{alias}")
        target = config.SshTarget(
            alias=alias,
            host="10.20.30.40",
            user="ops-diag",
            port=2222,
            key_mode=key_mode,
            key_path=key_path,
            known_hosts_path=self.known_hosts,
            access_mode=access_mode,
            data_class=data_class,
            timeout_seconds=timeout_seconds,
            lease_config_path=lease_config_path,
            allowed_units=allowed_units,
        )
        targets = config.load_targets(self.cfg_path)
        targets[alias] = target
        config.save_targets(self.cfg_path, targets)
        return target

    def test_ssh_flags_env_stripping_dlp_redaction_and_metadata_audit(self) -> None:
        self._save_target("box1", data_class="private")
        log_file = self.root / "ssh.json"
        token_parts = ("gh", "p_", "1234567890", "abcdefghij", "klmnopqrstuv")
        secret_token = "".join(token_parts)
        bearer_parts = ("synthetic", "bearer", "value1234567890")
        bearer_val = "".join(bearer_parts)
        header_parts = ("Authorization:", "Bearer", bearer_val)
        bearer_line = " ".join(header_parts) + "\n"
        fake_ssh = self.make_fake_ssh(
            log_file,
            stdout_text=f"token={secret_token} host=10.20.30.40 ok\n",
            stderr_text=bearer_line,
        )
        out, err = io.StringIO(), io.StringIO()

        with mock.patch.dict(
            os.environ,
            {"SSH_AUTH_SOCK": "/tmp/evil.sock", "SSH_AGENT_PID": "99999"},
        ):
            rc = cli.main(
                [
                    "--config",
                    str(self.cfg_path),
                    "--audit-log",
                    str(self.audit_path),
                    "--non-interactive",
                    "diag",
                    "box1",
                    "service-status",
                    "nginx.service",
                ],
                stdout=out,
                stderr=err,
                ssh_bin=str(fake_ssh),
            )

        self.assertEqual(rc, 0)
        recorded = json.loads(log_file.read_text(encoding="utf-8"))
        self.assertIsNone(recorded["ssh_auth_sock"])
        self.assertIsNone(recorded["ssh_agent_pid"])
        argv = recorded["argv"]
        self.assertIn("IdentitiesOnly=yes", argv)
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn(f"UserKnownHostsFile={self.known_hosts}", argv)
        self.assertIn("ForwardAgent=no", argv)
        self.assertIn("ForwardX11=no", argv)
        self.assertIn("ClearAllForwardings=yes", argv)
        self.assertIn("ConnectTimeout=10", argv)
        self.assertEqual(argv[-1], "systemctl status --no-pager -- nginx.service")

        # DLP redaction + private warning header
        self.assertIn("data_class=private", err.getvalue())
        self.assertNotIn(secret_token, out.getvalue())
        self.assertNotIn("10.20.30.40", out.getvalue())
        self.assertNotIn(bearer_val, err.getvalue())
        self.assertIn("[REDACTED:", out.getvalue())

        # Audit log is 0600 and metadata-only (no secrets or raw stdout)
        self.assertEqual(
            stat.S_IMODE(self.audit_path.lstat().st_mode), stat.S_IRUSR | stat.S_IWUSR
        )
        audit_text = self.audit_path.read_text(encoding="utf-8")
        self.assertNotIn(secret_token, audit_text)
        self.assertNotIn(bearer_val, audit_text)
        entry = json.loads(audit_text.strip().splitlines()[-1])
        self.assertEqual(entry["action"], "diag")
        self.assertEqual(entry["alias"], "box1")
        self.assertEqual(entry["operation"], "service-status")
        self.assertEqual(entry["status"], "ok")
        self.assertGreater(sum(entry["redactions"].values()), 0)

    def test_fido2_target_requires_tty_and_emits_presence_prompt(self) -> None:
        self._save_target("fido-box", key_mode="fido2-sk")
        log_file = self.root / "ssh.json"
        fake_ssh = self.make_fake_ssh(log_file, stdout_text="up 1 day\n")

        # Non-interactive fails fast
        err_fail = io.StringIO()
        rc_fail = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "--non-interactive",
                "test",
                "fido-box",
            ],
            stdout=io.StringIO(),
            stderr=err_fail,
            stdin=io.StringIO(),
            ssh_bin=str(fake_ssh),
        )
        self.assertNotEqual(rc_fail, 0)
        self.assertFalse(log_file.exists())

        # Interactive TTY emits presence prompt and runs
        out_ok, err_ok, fake_in = io.StringIO(), _FakeTty(), _FakeTty()
        rc_ok = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "test",
                "fido-box",
            ],
            stdout=out_ok,
            stderr=err_ok,
            stdin=fake_in,
            ssh_bin=str(fake_ssh),
        )
        self.assertEqual(rc_ok, 0)
        self.assertIn(keys.FIDO2_PRESENCE_PROMPT, err_ok.getvalue())

    def test_probe_allowlist_and_injection_rejection(self) -> None:
        self.assertEqual(probes.build_probe_command("uptime"), ["uptime"])
        self.assertEqual(probes.build_probe_command("disk"), ["df", "-hP"])
        self.assertEqual(probes.build_probe_command("memory"), ["free", "-m"])
        self.assertEqual(probes.build_probe_command("sockets"), ["ss", "-tulpn"])
        self.assertEqual(probes.build_probe_command("routes"), ["ip", "route", "show"])
        self.assertEqual(probes.build_probe_command("dns"), ["resolvectl", "status"])
        self.assertEqual(
            probes.build_probe_command("service-status", unit="sshd.service"),
            ["systemctl", "status", "--no-pager", "--", "sshd.service"],
        )
        self.assertEqual(
            probes.build_probe_command("journal", unit="app@1.service", lines=100),
            ["journalctl", "--no-pager", "-u", "app@1.service", "-n", "100"],
        )

        for bad_probe in ("shell", "cat", "uptime;id"):
            with self.assertRaises(probes.ProbeError):
                probes.build_probe_command(bad_probe)

        for bad_unit in (
            "nginx;id",
            "$(whoami)",
            "../etc/passwd",
            "-o",
            "foo bar",
            "a\nb",
        ):
            with self.assertRaises(probes.ProbeError, msg=bad_unit):
                probes.build_probe_command("service-status", unit=bad_unit)

        for bad_lines in (0, -5, 501):
            with self.assertRaises(probes.ProbeError):
                probes.build_probe_command(
                    "journal", unit="sshd.service", lines=bad_lines
                )

    def test_exec_denied_on_read_only_target(self) -> None:
        self._save_target("ro-box", access_mode="read-only")
        err = io.StringIO()
        rc = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "exec",
                "ro-box",
                "--issue",
                "owner/repo#476",
                "--",
                "systemctl",
                "reload",
                "nginx",
            ],
            stdout=io.StringIO(),
            stderr=err,
        )
        self.assertEqual(rc, 3)
        self.assertIn("ssh -t host 'sudo ...'", err.getvalue())
        entry = json.loads(self.audit_path.read_text(encoding="utf-8").strip())
        self.assertEqual(entry["status"], "denied")
        self.assertEqual(entry["reason"], "read_only_target")

    def test_exec_lease_gated_write_blocks_destructive_and_docker_and_verifies_lease(
        self,
    ) -> None:
        # Set up a real LeaseStore with ssh-write:wr-box scope
        store_dir = self.root / "lease-store"
        store_dir.mkdir(mode=stat.S_IRWXU)
        os.chmod(store_dir, stat.S_IRWXU)
        store = LeaseStore(
            store_dir,
            _FakeSigner(),
            allowed_scopes={"ssh-write:wr-box"},
            allow_same_uid_for_tests=True,
        )
        uid = os.geteuid()
        granted = store.grant(
            caller_uid=uid,
            target_uid=uid,
            scope="ssh-write:wr-box",
            issues=["owner/repo#476"],
            ttl_seconds=600,
            budget_microusd_cap=0,
            max_calls=2,
            note="restart nginx for #476",
        )
        lease_id = granted["lease_id"]

        lease_cfg = self.cfg_dir / "shit.toml"
        lease_cfg.write_text(
            f'[leases]\nbroker_uid = {uid + 1}\nsocket_path = "/tmp/unused.sock"\n',
            encoding="utf-8",
        )
        os.chmod(lease_cfg, stat.S_IRUSR | stat.S_IWUSR)

        self._save_target(
            "wr-box",
            access_mode="lease-gated-write",
            lease_config_path=lease_cfg,
            allowed_units=("example.service", "nginx"),
        )
        log_file = self.root / "ssh-exec.json"
        fake_ssh = self.make_fake_ssh(log_file, stdout_text="reloaded\n")

        # Blocked commands denied even with valid lease (closed allowlist closes SSH-1 & SSH-2)
        for blocked_cmd in (
            ["python3", "-c", "__import__('os').system('rm -rf /writable/path')"],
            ["busybox", "sh"],
            ["/usr/bin/docker", "ps"],
            ["docker", "run", "--privileged", "alpine"],
            ["podman", "ps"],
            ["sudo", "id"],
            ["rm", "-rf", "--", "/"],
            ["reboot"],
            ["systemctl", "reboot"],
            ["systemctl", "restart", "reboot.target"],
            ["systemctl", "restart", "systemd-reboot.service"],
            ["systemctl", "restart", "systemd-poweroff.service"],
            ["systemctl", "restart", "sshd.service"],
            ["systemctl", "restart", "docker.service"],
            ["systemctl", "restart", "unlisted.service"],
            ["service", "unlisted", "restart"],
            ["iptables", "-F"],
            ["curl", "--unix-socket", "/var/run/docker.sock", "http://localhost/info"],
            ["echo", "hi;id"],
            ["env", "docker", "ps"],
            ["/usr/bin/systemctl", "restart", "example.service"],
            ["unlisted-binary", "--flag"],
            ["perl", "-e", "system('id')"],
        ):
            err = io.StringIO()
            rc = cli.main(
                [
                    "--config",
                    str(self.cfg_path),
                    "--audit-log",
                    str(self.audit_path),
                    "--non-interactive",
                    "exec",
                    "wr-box",
                    "--issue",
                    "owner/repo#476",
                    "--lease-id",
                    lease_id,
                    "--",
                    *blocked_cmd,
                ],
                stdout=io.StringIO(),
                stderr=err,
                ssh_bin=str(fake_ssh),
            )
            self.assertEqual(rc, 3, f"expected block for {blocked_cmd}")
            self.assertFalse(log_file.exists())

        def fake_broker_call(_cfg, action, fields):
            self.assertEqual(action, "authorize")
            return store.authorize_lease(caller_uid=uid, **fields)

        # Wrong issue fails lease verification
        with mock.patch("shit_lease_broker.call", side_effect=fake_broker_call):
            err_bad = io.StringIO()
            rc_bad = cli.main(
                [
                    "--config",
                    str(self.cfg_path),
                    "--audit-log",
                    str(self.audit_path),
                    "--non-interactive",
                    "exec",
                    "wr-box",
                    "--issue",
                    "owner/repo#999",
                    "--lease-id",
                    lease_id,
                    "--",
                    "systemctl",
                    "reload",
                    "nginx",
                ],
                stdout=io.StringIO(),
                stderr=err_bad,
                ssh_bin=str(fake_ssh),
            )
            self.assertEqual(rc_bad, 4)
            self.assertIn("lease authorization denied", err_bad.getvalue())

        # Valid issue + valid lease + allowlisted command succeeds
        self.assertEqual(
            probes.validate_exec_command(
                ["systemctl", "restart", "example.service"],
                allowed_units=("example.service",),
            ),
            ["systemctl", "restart", "--", "example.service"],
        )
        self.assertEqual(
            probes.validate_exec_command(
                ["service", "nginx", "reload"], allowed_units=("nginx",)
            ),
            ["service", "nginx", "reload"],
        )
        # Fail-closed when allowed_units is empty
        with self.assertRaisesRegex(probes.ProbeError, "allowed_units"):
            probes.validate_exec_command(["systemctl", "restart", "example.service"])
        self.assertEqual(
            probes.validate_exec_command(["journalctl", "--vacuum-time=7d"]),
            ["journalctl", "--vacuum-time=7d"],
        )
        self.assertEqual(
            probes.validate_exec_command(["apt-get", "update"]),
            ["apt-get", "update"],
        )
        self.assertEqual(
            probes.validate_exec_command(["logrotate", "-f", "/etc/logrotate.d/nginx"]),
            ["logrotate", "-f", "/etc/logrotate.d/nginx"],
        )
        with mock.patch("shit_lease_broker.call", side_effect=fake_broker_call):
            out_ok, err_ok = io.StringIO(), io.StringIO()
            rc_ok = cli.main(
                [
                    "--config",
                    str(self.cfg_path),
                    "--audit-log",
                    str(self.audit_path),
                    "--non-interactive",
                    "exec",
                    "wr-box",
                    "--issue",
                    "owner/repo#476",
                    "--lease-id",
                    lease_id,
                    "--",
                    "systemctl",
                    "restart",
                    "example.service",
                ],
                stdout=out_ok,
                stderr=err_ok,
                ssh_bin=str(fake_ssh),
            )
            self.assertEqual(rc_ok, 0, err_ok.getvalue())
            self.assertEqual(out_ok.getvalue(), "reloaded\n")

    def test_output_cap_kills_noisy_child_mid_stream(self) -> None:
        self._save_target("noisy-box", timeout_seconds=10)
        noisy_ssh = _make_fake_exec(
            self.bin_dir,
            "noisy-ssh",
            """
import sys
chunk = b"A" * 65536
for _ in range(64):
    try:
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
    except BrokenPipeError:
        break
""",
        )
        err = io.StringIO()
        rc = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "--non-interactive",
                "test",
                "noisy-box",
            ],
            stdout=io.StringIO(),
            stderr=err,
            ssh_bin=str(noisy_ssh),
        )
        self.assertEqual(rc, 2)
        self.assertIn("byte limit", err.getvalue())

    def test_exec_audit_fail_closed_and_timeout_records_attempt_and_outcome(
        self,
    ) -> None:
        uid = os.geteuid()
        lease_cfg = self.cfg_dir / "shit-audit.toml"
        lease_cfg.write_text(
            f'[leases]\nbroker_uid = {uid + 1}\nsocket_path = "/tmp/unused.sock"\n',
            encoding="utf-8",
        )
        os.chmod(lease_cfg, stat.S_IRUSR | stat.S_IWUSR)
        self._save_target(
            "audit-box",
            access_mode="lease-gated-write",
            timeout_seconds=1,
            lease_config_path=lease_cfg,
            allowed_units=("example.service",),
        )
        log_file = self.root / "audit-ssh.json"
        fake_ssh = self.make_fake_ssh(log_file, sleep_seconds=10.0)

        def fake_broker_ok(_cfg, action, fields):
            return {"lease_id": fields["lease_id"], "status": "ok"}

        # (a) Audit write failure before run_ssh aborts execution without invoking ssh
        sym_audit = self.audit_dir / "sym-audit.jsonl"
        target_dummy = self.audit_dir / "real-target.jsonl"
        target_dummy.write_text("", encoding="utf-8")
        os.symlink(target_dummy, sym_audit)
        with mock.patch("shit_lease_broker.call", side_effect=fake_broker_ok):
            err_fail = io.StringIO()
            rc_fail = cli.main(
                [
                    "--config",
                    str(self.cfg_path),
                    "--audit-log",
                    str(sym_audit),
                    "--non-interactive",
                    "exec",
                    "audit-box",
                    "--issue",
                    "owner/repo#476",
                    "--lease-id",
                    "0123456789abcdef0123456789abcdef",
                    "--",
                    "systemctl",
                    "restart",
                    "example.service",
                ],
                stdout=io.StringIO(),
                stderr=err_fail,
                ssh_bin=str(fake_ssh),
            )
        self.assertEqual(rc_fail, 2)
        self.assertFalse(log_file.exists())

        # (b) Timeout still records both attempt and outcome in audit log
        timeout_audit = self.audit_dir / "timeout-audit.jsonl"
        with mock.patch("shit_lease_broker.call", side_effect=fake_broker_ok):
            err_to = io.StringIO()
            rc_to = cli.main(
                [
                    "--config",
                    str(self.cfg_path),
                    "--audit-log",
                    str(timeout_audit),
                    "--non-interactive",
                    "exec",
                    "audit-box",
                    "--issue",
                    "owner/repo#476",
                    "--lease-id",
                    "0123456789abcdef0123456789abcdef",
                    "--",
                    "systemctl",
                    "restart",
                    "example.service",
                ],
                stdout=io.StringIO(),
                stderr=err_to,
                ssh_bin=str(fake_ssh),
            )
        self.assertEqual(rc_to, 2)
        rows = [
            json.loads(line)
            for line in timeout_audit.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual([r.get("phase") for r in rows], ["attempt", "outcome"])
        self.assertEqual(rows[0]["status"], "started")
        self.assertEqual(rows[1]["status"], "error")
        self.assertEqual(rows[1]["reason"], "runner_error")

    def test_blocked_cmd_and_malformed_lease_id_never_leak_into_audit(self) -> None:
        self._save_target("leak-box", access_mode="lease-gated-write")
        secret_cmd_parts = ("leak", "cmd", "secret987654321")
        secret_cmd = "-".join(secret_cmd_parts)
        bad_lease_id = "bad lease\tid\nwith-token-xyz"
        leak_audit = self.audit_dir / "leak-audit.jsonl"
        rc = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(leak_audit),
                "--non-interactive",
                "exec",
                "leak-box",
                "--issue",
                "owner/repo#476",
                "--lease-id",
                bad_lease_id,
                "--",
                secret_cmd,
            ],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        self.assertEqual(rc, 3)
        raw_log = leak_audit.read_text(encoding="utf-8")
        self.assertNotIn(secret_cmd, raw_log)
        self.assertNotIn("with-token-xyz", raw_log)
        entry = json.loads(raw_log.strip())
        self.assertEqual(entry["operation"], "blocked-command")
        self.assertEqual(entry["lease_id"], "invalid-lease-id")

        # Non-32-hex token-shaped lease IDs are also sanitized to invalid-lease-id (SSH-6)
        from shit_ssh.audit import sanitize_lease_id

        self.assertEqual(sanitize_lease_id("tok_not_a_lease_id"), "invalid-lease-id")
        self.assertEqual(
            sanitize_lease_id("0123456789abcdef0123456789abcdef"),
            "0123456789abcdef0123456789abcdef",
        )

    def test_whitespace_and_control_chars_in_paths_rejected(self) -> None:
        for bad_path in (
            "/tmp/path with spaces/key",
            "/tmp/path\twith\ttab/key",
            "/tmp/path\nwith\nnewline/key",
            "/tmp/path\x07bell/key",
        ):
            with self.assertRaisesRegex(
                config.SshConfigError, "whitespace or control characters"
            ):
                config.validate_safe_path_string(bad_path, "key_path")

    def test_timeout_kills_hung_ssh_process(self) -> None:
        self._save_target("slow-box", timeout_seconds=1)
        log_file = self.root / "slow.json"
        fake_ssh = self.make_fake_ssh(log_file, sleep_seconds=10.0)
        err = io.StringIO()
        rc = cli.main(
            [
                "--config",
                str(self.cfg_path),
                "--audit-log",
                str(self.audit_path),
                "--non-interactive",
                "test",
                "slow-box",
            ],
            stdout=io.StringIO(),
            stderr=err,
            ssh_bin=str(fake_ssh),
        )
        self.assertEqual(rc, 2)
        self.assertIn("timed out", err.getvalue())
        # Verify test timeout still leaves attempt + outcome audit records
        rows = [
            json.loads(line)
            for line in self.audit_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual([r.get("phase") for r in rows], ["attempt", "outcome"])
        self.assertEqual(rows[1]["status"], "error")

    def test_trusted_binary_resolution_and_fixed_safe_path(self) -> None:
        with mock.patch.dict(os.environ, {"PATH": "/tmp/attacker:/usr/bin"}):
            env = keys.clean_subprocess_env()
        self.assertEqual(env["PATH"], "/usr/bin:/bin")

        with self.assertRaisesRegex(keys.KeyErrorPolicy, "non-absolute"):
            keys.resolve_trusted_binary("evil-ssh", default_name="ssh")

        # Symlinked executable rejected
        real_bin = _make_fake_exec(self.bin_dir, "real-bin", "pass")
        sym_bin = self.bin_dir / "sym-bin"
        os.symlink(real_bin, sym_bin)
        with self.assertRaisesRegex(keys.KeyErrorPolicy, "symlink"):
            keys.resolve_trusted_binary(str(sym_bin), default_name="ssh")

        # Group-writable executable rejected
        os.chmod(real_bin, stat.S_IRWXU | stat.S_IWGRP)
        with self.assertRaisesRegex(keys.KeyErrorPolicy, "writable"):
            keys.resolve_trusted_binary(str(real_bin), default_name="ssh")

    def test_json_depth_duplicate_keys_git_repo_and_symlink_parent_rejected(
        self,
    ) -> None:
        # Deeply nested JSON rejected before parsing
        deep_cfg = self.cfg_dir / "deep.json"
        deep_cfg.write_text("[" * 40 + "]" * 40, encoding="utf-8")
        os.chmod(deep_cfg, stat.S_IRUSR | stat.S_IWUSR)
        with self.assertRaisesRegex(config.SshConfigError, "nesting depth"):
            config.load_targets(deep_cfg)

        # Duplicate JSON keys rejected
        dup_cfg = self.cfg_dir / "dup.json"
        dup_cfg.write_text(
            '{"version": 1, "version": 1, "targets": {}}', encoding="utf-8"
        )
        os.chmod(dup_cfg, stat.S_IRUSR | stat.S_IWUSR)
        with self.assertRaisesRegex(config.SshConfigError, "duplicate key"):
            config.load_targets(dup_cfg)

        # Symlinked ancestor directory rejected by dir_fd traversal
        real_dir = self.root / "real-dir"
        real_dir.mkdir(mode=stat.S_IRWXU)
        sym_dir = self.root / "sym-dir"
        os.symlink(real_dir, sym_dir)
        with self.assertRaisesRegex(config.SshConfigError, "symlink"):
            config.open_trusted_dir_fd(sym_dir)

        # Config and audit paths inside a Git repository are rejected
        fake_repo = self.root / "git-repo"
        fake_repo.mkdir(mode=stat.S_IRWXU)
        (fake_repo / ".git").mkdir(mode=stat.S_IRWXU)
        with self.assertRaisesRegex(
            config.SshConfigError, "outside any Git repository"
        ):
            config.save_targets(fake_repo / "ssh-targets.json", {})
        from shit_ssh.audit import append_audit_event

        with self.assertRaisesRegex(
            config.SshConfigError, "outside any Git repository"
        ):
            append_audit_event(
                fake_repo / "audit.jsonl",
                action="test",
                alias="box1",
                status="ok",
            )

    def test_remote_setup_mode_dispatch_fail_closed_pinning_and_next_step(self) -> None:
        ro_text = cli.render_remote_setup(
            "ro-box", "ops-diag", None, access_mode="read-only"
        )
        self.assertIn('command="/usr/local/libexec/shit-ro-dispatch"', ro_text)
        self.assertIn("EXPECTED_FP", ro_text)
        self.assertIn("Next required step:", ro_text)

        wr_text = cli.render_remote_setup(
            "wr-box", "ops-diag", None, access_mode="lease-gated-write"
        )
        self.assertIn('command="/usr/local/libexec/shit-maint-dispatch"', wr_text)
        self.assertIn("Next required step:", wr_text)

    def test_post_exec_audit_failure_preserves_completed_output_and_exit(self) -> None:
        self._save_target("post-box", access_mode="read-only")
        log_file = self.root / "post.json"
        fake_ssh = self.make_fake_ssh(
            log_file, stdout_text="completed-ok\n", returncode=0
        )

        real_append = cli.append_audit_event
        calls = {"count": 0}

        def fail_second(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 2:
                raise OSError("disk full")
            return real_append(*args, **kwargs)

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "append_audit_event", side_effect=fail_second):
            rc = cli.main(
                [
                    "--config",
                    str(self.cfg_path),
                    "--audit-log",
                    str(self.audit_path),
                    "--non-interactive",
                    "test",
                    "post-box",
                ],
                stdout=out,
                stderr=err,
                ssh_bin=str(fake_ssh),
            )
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue(), "completed-ok\n")
        self.assertIn("WARNING: remote command completed (exit=0)", err.getvalue())

    def test_symlink_and_loose_permission_config_rejected(self) -> None:
        self._save_target("box1")
        os.chmod(self.cfg_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
        with self.assertRaisesRegex(config.SshConfigError, "permissive"):
            config.load_targets(self.cfg_path)
        os.chmod(self.cfg_path, stat.S_IRUSR | stat.S_IWUSR)

        sym_cfg = self.cfg_dir / "sym.json"
        os.symlink(self.cfg_path, sym_cfg)
        with self.assertRaisesRegex(config.SshConfigError, "symlink"):
            config.load_targets(sym_cfg)

    def test_list_json_output_omits_secrets(self) -> None:
        self._save_target("alpha-box")
        out = io.StringIO()
        rc = cli.main(
            ["--config", str(self.cfg_path), "list", "--json"],
            stdout=out,
            stderr=io.StringIO(),
        )
        self.assertEqual(rc, 0)
        rows = json.loads(out.getvalue())
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["alias"], "alpha-box")
        self.assertEqual(rows[0]["access_mode"], "read-only")
        self.assertNotIn("key_path", rows[0])

    def test_module_entrypoint_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "shit_ssh", "--help"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("shit-ssh", proc.stdout)

    def test_zero_em_dashes_in_shit_ssh_files(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        files = [
            *sorted((repo_root / "shit_ssh").rglob("*.py")),
            repo_root / "docs" / "ssh.md",
            repo_root / "tests" / "test_ssh.py",
        ]
        for path in files:
            self.assertNotIn("\u2014", path.read_text(encoding="utf-8"), str(path))


if __name__ == "__main__":
    unittest.main()
