# SPDX-License-Identifier: Apache-2.0
"""Tests for portable tools/registry verification, cooldown advisory, and isolated runner (SHIT#435)."""

from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import importlib.util
import io
import ipaddress
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Self
from unittest import mock

import _bootstrap  # noqa: F401
import _netguard

from shit import cli, cli_registry, cli_tools, tools_registry
from shit.errors import (
    CONFINEMENT,
    FAILED_CLOSED,
    INPUT_LIMIT,
    OK,
    PRECONDITION,
    REJECTED,
    USAGE,
)

ROOT = Path(__file__).resolve().parent.parent
NOW = dt.datetime(2026, 12, 30, 12, 0, 0, tzinfo=dt.UTC)


def _load_tools_run():
    spec = importlib.util.spec_from_file_location(
        "tools_run", ROOT / "scripts" / "tools_run.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tools_run = _load_tools_run()


def _write_0600(path: Path, data: bytes | str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    path.write_bytes(raw)
    os.chmod(path, 0o600)
    return path


def _write_0600_json(path: Path, obj: object) -> Path:
    return _write_0600(path, json.dumps(obj, indent=2, sort_keys=True) + "\n")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_fake_binary(directory: Path, name: str, script_body: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    target = directory / name
    target.write_text("#!/bin/sh\n" + script_body, encoding="utf-8")
    os.chmod(target, 0o700)
    return target


class _LoopbackServer:
    def __init__(self, handler_cls: type[http.server.BaseHTTPRequestHandler]) -> None:
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class SemVerAndHelpersTests(unittest.TestCase):
    def test_semver_ordering_and_prerelease(self):
        v_alpha1 = tools_registry.parse_semver("1.2.3-alpha.1")
        v_alpha2 = tools_registry.parse_semver("1.2.3-alpha.2")
        v_beta = tools_registry.parse_semver("1.2.3-beta")
        v_rel = tools_registry.parse_semver("v1.2.3")
        self.assertLess(v_alpha1, v_alpha2)
        self.assertLess(v_alpha2, v_beta)
        self.assertLess(v_beta, v_rel)
        self.assertEqual(str(v_rel), "1.2.3")

    def test_semver_rejects_malformed_and_leading_zero_prerelease(self):
        for bad in ("", "1.2", "01.2.3", "1.2.3-01", "1.2.3\n", "not-a-ver"):
            with (
                self.subTest(bad=bad),
                self.assertRaises(tools_registry.ToolsRegistryError) as cm,
            ):
                tools_registry.parse_semver(bad)
            self.assertEqual(cm.exception.code, REJECTED)

    def test_semver_ranges_and_extraction(self):
        v = tools_registry.parse_semver("0.177.4")
        self.assertTrue(tools_registry.matches_semver_range(v, ">=0.164.0,<1.0.0"))
        self.assertFalse(tools_registry.matches_semver_range(v, ">=0.180.0,<1.0.0"))
        self.assertEqual(
            str(tools_registry.extract_semver("tool version v2.57.3 (linux/amd64)")),
            "2.57.3",
        )
        self.assertIsNone(tools_registry.extract_semver("no version here"))
        self.assertIsNone(tools_registry.extract_semver("version 1.2.3-01"))
        with self.assertRaises(tools_registry.ToolsRegistryError):
            tools_registry.validate_semver_range("~=1.0.0")

    def test_timestamps_and_availability(self):
        ts = tools_registry.parse_utc_timestamp("2026-12-20T00:00:00Z")
        self.assertEqual(
            tools_registry.format_utc_timestamp(ts), "2026-12-20T00:00:00Z"
        )
        d = tools_registry.parse_utc_timestamp("2026-12-20")
        self.assertEqual(d, ts)
        with self.assertRaises(tools_registry.ToolsRegistryError):
            tools_registry.parse_utc_timestamp("2026-12-20T00:00:00")
        for state in tools_registry.AVAILABILITY_STATES:
            self.assertEqual(
                tools_registry.classify_availability(state, strict=True), state
            )
        self.assertEqual(tools_registry.classify_availability("bogus"), "unknown")
        with self.assertRaises(tools_registry.ToolsRegistryError):
            tools_registry.classify_availability("bogus", strict=True)

    def test_token_present_enforces_identifier_boundaries(self):
        self.assertTrue(
            tools_registry.token_present("Usage: run --sandbox mode", "--sandbox")
        )
        self.assertFalse(
            tools_registry.token_present("Usage: run --sandbox-extra mode", "--sandbox")
        )
        self.assertFalse(
            tools_registry.token_present("Usage: run my--sandbox mode", "--sandbox")
        )


class FileHygieneAndManifestTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, 0o700)
        self.cfg_dir = self.root / "cfg"
        self.cfg_dir.mkdir(mode=0o700)

    def _valid_manifest_obj(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "cooldown_days": 7,
            "tools": {
                "demo": {
                    "binary": "demo",
                    "min_version": "1.0.0",
                    "approved_versions": ["1.2.0"],
                    "approved_ranges": [">=1.0.0,<2.0.0"],
                    "approval_verdict": {
                        "verdict": "approved",
                        "ref": "review#42",
                        "pinned_version": "1.2.0",
                        "reviewed_at": "2026-12-20",
                    },
                }
            },
            "artifacts": [],
            "api_registries": {},
        }

    def test_valid_0600_manifest_loads_and_absent_optional_returns_defaults(self):
        missing = self.cfg_dir / "missing.json"
        default_m = tools_registry.load_manifest(missing, required=False)
        self.assertFalse(default_m.from_file)
        self.assertEqual(default_m.cooldown_days, 7)
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.load_manifest(missing, required=True)
        self.assertEqual(cm.exception.code, PRECONDITION)

        mf = _write_0600_json(
            self.cfg_dir / "approved-tools.json", self._valid_manifest_obj()
        )
        loaded = tools_registry.load_manifest(mf, required=True, include_defaults=False)
        self.assertTrue(loaded.from_file)
        self.assertIn("demo", loaded.tools)
        self.assertNotIn("git", loaded.tools)

    def test_manifest_rejects_bad_permissions_symlinks_hardlinks_fifo_and_writable_parent(
        self,
    ):
        mf = _write_0600_json(
            self.cfg_dir / "approved-tools.json", self._valid_manifest_obj()
        )

        # Non-0600 modes
        for mode in (0o644, 0o640, 0o620, 0o400):
            os.chmod(mf, mode)
            with (
                self.subTest(mode=oct(mode)),
                self.assertRaises(tools_registry.ToolsRegistryError) as cm,
            ):
                tools_registry.load_manifest(mf, required=True)
            self.assertEqual(cm.exception.code, CONFINEMENT)
        os.chmod(mf, 0o600)

        # Symlink file
        link = self.cfg_dir / "link.json"
        link.symlink_to(mf)
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.load_manifest(link, required=True)
        self.assertEqual(cm.exception.code, CONFINEMENT)

        # Symlink parent directory
        dir_link = self.root / "cfg-link"
        dir_link.symlink_to(self.cfg_dir)
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.load_manifest(
                dir_link / "approved-tools.json", required=True
            )
        self.assertEqual(cm.exception.code, CONFINEMENT)

        # Hardlink (st_nlink == 2)
        hard = self.cfg_dir / "hard.json"
        os.link(mf, hard)
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.load_manifest(mf, required=True)
        self.assertEqual(cm.exception.code, CONFINEMENT)
        hard.unlink()

        # FIFO must refuse without blocking
        fifo = self.cfg_dir / "pipe.json"
        os.mkfifo(fifo, 0o600)
        signal.alarm(5)
        self.addCleanup(signal.alarm, 0)
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.load_manifest(fifo, required=True)
        self.assertEqual(cm.exception.code, CONFINEMENT)

        # Writable parent directory
        os.chmod(self.cfg_dir, 0o770)
        self.addCleanup(os.chmod, self.cfg_dir, 0o700)
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.load_manifest(mf, required=True)
        self.assertEqual(cm.exception.code, CONFINEMENT)

    def test_manifest_rejects_duplicate_keys_unknown_fields_bad_types_and_limits(self):
        # Duplicate JSON key
        dup = _write_0600(
            self.cfg_dir / "dup.json",
            '{"schema_version": 1, "cooldown_days": 7, "cooldown_days": 0}\n',
        )
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.load_manifest(dup, required=True)
        self.assertEqual(cm.exception.code, REJECTED)

        # schema_version bool/float confusion
        for bad_ver in (True, 1.0, 2):
            bad_obj = {"schema_version": bad_ver}
            with (
                self.subTest(bad_ver=bad_ver),
                self.assertRaises(tools_registry.ToolsRegistryError) as cm,
            ):
                tools_registry.parse_manifest(bad_obj)
            self.assertEqual(cm.exception.code, REJECTED)

        # Unknown key
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.parse_manifest({"schema_version": 1, "unknown_key": 1})
        self.assertEqual(cm.exception.code, REJECTED)

        # Control and bidi chars
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.parse_manifest(
                {
                    "schema_version": 1,
                    "tools": {"demo": {"binary": "demo\u202e"}},
                }
            )
        self.assertEqual(cm.exception.code, REJECTED)

        # custom_json rejects query and fragment
        for bad_url in (
            "https://example.invalid/release.json?token=secret",
            "https://example.invalid/release.json#frag",
            "https://user:pass@example.invalid/release.json",
            "http://example.invalid/release.json",
        ):
            with (
                self.subTest(bad_url=bad_url),
                self.assertRaises(tools_registry.ToolsRegistryError) as cm,
            ):
                tools_registry.parse_manifest(
                    {
                        "schema_version": 1,
                        "tools": {
                            "demo": {
                                "upstream": {"kind": "custom_json", "url": bad_url}
                            }
                        },
                    }
                )
            self.assertEqual(cm.exception.code, REJECTED)

        # Oversize manifest
        big = _write_0600(
            self.cfg_dir / "big.json",
            b'{"schema_version":1,"pad":"'
            + b"x" * tools_registry.MAX_MANIFEST_BYTES
            + b'"}',
        )
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.load_manifest(big, required=True)
        self.assertEqual(cm.exception.code, INPUT_LIMIT)

        # Deep nesting
        deep = _write_0600(
            self.cfg_dir / "deep.json",
            b'{"a":' * 15 + b"1" + b"}" * 15,
        )
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.load_manifest(deep, required=True)
        self.assertEqual(cm.exception.code, INPUT_LIMIT)


class OfflineAdvisoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, 0o700)
        self.cfg_dir = self.root / "cfg"
        self.state_dir = self.root / "state"
        self.bin_dir = self.root / "bin"
        self.cfg_dir.mkdir(mode=0o700)
        self.state_dir.mkdir(mode=0o700)
        self.binary = _make_fake_binary(self.bin_dir, "demo", "echo demo 1.0.0\n")
        st = self.binary.lstat()
        self.mtime_ns = st.st_mtime_ns
        self.size = st.st_size
        self.guard = _netguard.NetGuard()
        self.guard.install()
        self.addCleanup(self.guard.uninstall)

    def _cache_entry(
        self, *, published_at: str, latest: str = "1.2.0"
    ) -> dict[str, object]:
        return {
            "schema_version": 1,
            "checked_at": "2026-12-30T11:00:00Z",
            "cooldown_days": 7,
            "tools": {
                "demo": {
                    "installed_version": "1.0.0",
                    "binary_path": str(self.binary),
                    "binary_mtime_ns": self.mtime_ns,
                    "binary_size": self.size,
                    "latest_version": latest,
                    "published_at": published_at,
                    "source": "https://example.invalid/demo.json",
                    "status": "needs_inspection",
                    "availability": "ready",
                    "error": "",
                }
            },
        }

    def test_advisory_silent_when_no_cache_or_within_cooldown_and_fires_past_cooldown(
        self,
    ):
        manifest = self.cfg_dir / "approved-tools.json"
        cache = self.state_dir / "cache.json"

        # Absent cache -> silent
        rep = tools_registry.read_advisory(
            manifest_path=manifest, cache_path=cache, now=NOW
        )
        self.assertEqual(rep.status, "no_cache")
        self.assertEqual(rep.line, "")

        # 6d23h59m -> still within 7d cooldown -> silent
        _write_0600_json(cache, self._cache_entry(published_at="2026-12-23T12:01:00Z"))
        rep = tools_registry.read_advisory(
            manifest_path=manifest, cache_path=cache, now=NOW
        )
        self.assertEqual(rep.status, "ok")
        self.assertEqual(rep.line, "")

        # Exactly 7d00m -> clears cooldown -> ready for inspection
        _write_0600_json(cache, self._cache_entry(published_at="2026-12-23T12:00:00Z"))
        rep = tools_registry.read_advisory(
            manifest_path=manifest, cache_path=cache, now=NOW
        )
        self.assertEqual(rep.status, "ok")
        self.assertIn("past 7d cooldown, ready for inspection", rep.line)

        # Approved in manifest -> approved update ready
        _write_0600_json(
            manifest,
            {
                "schema_version": 1,
                "cooldown_days": 7,
                "tools": {"demo": {"approved_versions": ["1.2.0"]}},
            },
        )
        rep = tools_registry.read_advisory(
            manifest_path=manifest, cache_path=cache, now=NOW
        )
        self.assertIn("approved update ready; run shit tools verify demo", rep.line)

        # Rejected verdict -> never recommended
        _write_0600_json(
            manifest,
            {
                "schema_version": 1,
                "cooldown_days": 7,
                "tools": {
                    "demo": {
                        "approved_ranges": [">=1.0.0,<2.0.0"],
                        "approval_verdict": {
                            "verdict": "rejected",
                            "ref": "review#99",
                            "pinned_version": "1.2.0",
                        },
                    }
                },
            },
        )
        rep = tools_registry.read_advisory(
            manifest_path=manifest, cache_path=cache, now=NOW
        )
        self.assertEqual(rep.line, "")
        self.assertEqual(self.guard.attempts, [])

    def test_advisory_suppresses_stale_binary_and_handles_untrusted_cache_safely(self):
        manifest = self.cfg_dir / "approved-tools.json"
        cache = _write_0600_json(
            self.state_dir / "cache.json",
            self._cache_entry(published_at="2026-12-01T00:00:00Z"),
        )
        # Mutate binary on disk -> size changes -> stale advisory suppressed
        self.binary.write_text(
            "#!/bin/sh\necho demo 1.2.0 upgraded\n", encoding="utf-8"
        )
        rep = tools_registry.read_advisory(
            manifest_path=manifest, cache_path=cache, now=NOW
        )
        self.assertEqual(rep.line, "")

        # World-readable cache -> fail-safe, non-blocking, zero untrusted stdout
        os.chmod(cache, 0o644)
        out, err = io.StringIO(), io.StringIO()
        code = cli_tools.main(
            ["advisory", "--manifest", str(manifest), "--cache", str(cache)],
            now=NOW,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, OK)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("0600", err.getvalue())

    def test_advisory_evaluates_api_registries(self):
        manifest = _write_0600_json(
            self.cfg_dir / "approved-tools.json",
            {
                "schema_version": 1,
                "api_registries": {
                    "cloud-a": {
                        "availability": "ready",
                        "pricing_updated_at": "2026-10-01",
                        "max_pricing_age_days": 30,
                        "configured_models": ["old-model", "new-model"],
                        "deprecated_models": ["old-model"],
                        "remaining_budget_microdollars": 500_000,
                        "low_budget_threshold_microdollars": 1_000_000,
                    },
                    "disabled-b": {
                        "availability": "disabled",
                        "pricing_updated_at": "2020-01-01",
                        "max_pricing_age_days": 1,
                    },
                },
            },
        )
        rep = tools_registry.read_advisory(
            manifest_path=manifest, cache_path=self.state_dir / "absent.json", now=NOW
        )
        states = {item.state for item in rep.advisories}
        self.assertEqual(states, {"stale_pricing", "deprecated_model", "low_budget"})
        self.assertNotIn("disabled-b", rep.line)


class RegistryVerifyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, 0o700)
        self.cfg_dir = self.root / "cfg"
        self.art_dir = self.root / "artifacts"
        self.bin_dir = self.root / "bin"
        self.cfg_dir.mkdir(mode=0o700)
        self.art_dir.mkdir(mode=0o700)
        self.bin_dir.mkdir(mode=0o700)

    def test_registry_verify_ok_drift_missing_symlink_hardlink_and_fifo(self):
        skill = self.art_dir / "SKILL.md"
        skill_bytes = b"# Verified skill\n"
        skill.write_bytes(skill_bytes)
        os.chmod(skill, 0o600)

        opt_hook = self.art_dir / "optional.sh"
        binary = _make_fake_binary(self.bin_dir, "pinnedbin", "echo 1.0.0\n")
        bin_hash = _sha256_bytes(binary.read_bytes())

        manifest = _write_0600_json(
            self.cfg_dir / "approved-tools.json",
            {
                "schema_version": 1,
                "tools": {
                    "pinnedbin": {
                        "binary": "pinnedbin",
                        "required": True,
                        "binary_sha256": bin_hash,
                    }
                },
                "artifacts": [
                    {
                        "id": "skill:sample",
                        "kind": "skill",
                        "path": str(skill),
                        "sha256": _sha256_bytes(skill_bytes),
                        "required": True,
                    },
                    {
                        "id": "hook:optional",
                        "kind": "hook",
                        "path": str(opt_hook),
                        "sha256": "0" * 64,
                        "required": False,
                    },
                ],
            },
        )
        env = {"HOME": str(self.root), "PATH": str(self.bin_dir)}

        # Valid: required skill + pinned binary match; optional hook missing -> OK
        out, err = io.StringIO(), io.StringIO()
        code = cli_registry.main(
            ["verify", "--manifest", str(manifest), "--json"],
            env=env,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, OK, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["ok"])

        # Tamper skill -> drift -> exit 8
        skill.write_bytes(b"# Tampered skill\n")
        out = io.StringIO()
        code = cli_registry.main(
            ["verify", "--manifest", str(manifest), "--json"], env=env, stdout=out
        )
        self.assertEqual(code, FAILED_CLOSED)
        self.assertEqual(json.loads(out.getvalue())["results"][0]["status"], "drift")

        # Hardlink artifact -> unreadable -> exit 8
        skill.write_bytes(skill_bytes)
        alias = self.art_dir / "alias.md"
        os.link(skill, alias)
        code = cli_registry.main(
            ["verify", "--manifest", str(manifest)], env=env, stdout=io.StringIO()
        )
        self.assertEqual(code, FAILED_CLOSED)
        alias.unlink()

        # Symlink artifact -> unreadable -> exit 8
        other = self.art_dir / "real.md"
        other.write_bytes(skill_bytes)
        skill.unlink()
        skill.symlink_to(other)
        code = cli_registry.main(
            ["verify", "--manifest", str(manifest)], env=env, stdout=io.StringIO()
        )
        self.assertEqual(code, FAILED_CLOSED)

        # FIFO artifact -> non-blocking unreadable -> exit 8
        skill.unlink()
        os.mkfifo(skill, 0o600)
        signal.alarm(5)
        self.addCleanup(signal.alarm, 0)
        code = cli_registry.main(
            ["verify", "--manifest", str(manifest)], env=env, stdout=io.StringIO()
        )
        self.assertEqual(code, FAILED_CLOSED)

        # Missing required artifact -> missing -> exit 8
        skill.unlink()
        code = cli_registry.main(
            ["verify", "--manifest", str(manifest)], env=env, stdout=io.StringIO()
        )
        self.assertEqual(code, FAILED_CLOSED)


class WriteCacheTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, 0o700)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(mode=0o700)

    def test_write_cache_atomic_0600_merge_preserve_and_refuse_symlink_hardlink(self):
        cache_path = self.state_dir / "tool-updates-cache.json"
        initial = tools_registry.ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-29T00:00:00Z",
            cooldown_days=7,
            tools={
                "alpha": tools_registry.CachedToolEntry(
                    name="alpha",
                    installed_version="1.0.0",
                    binary_path="/usr/bin/alpha",
                    binary_mtime_ns=123,
                    binary_size=456,
                    latest_version="1.5.0",
                    published_at="2026-12-10T00:00:00Z",
                    source="https://example.invalid/alpha.json",
                    status="needs_inspection",
                ),
                "beta": tools_registry.CachedToolEntry(
                    name="beta",
                    installed_version="2.0.0",
                    binary_path="/usr/bin/beta",
                    binary_mtime_ns=123,
                    binary_size=456,
                    latest_version="2.0.0",
                    published_at="2026-12-10T00:00:00Z",
                    source="https://example.invalid/beta.json",
                    status="current",
                ),
            },
        )
        tools_registry.write_cache(cache_path, initial)
        self.assertEqual(stat.S_IMODE(cache_path.lstat().st_mode), 0o600)

        # Partial update on alpha with transient unavailable preserves prior release fields AND keeps beta
        transient = tools_registry.ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-30T00:00:00Z",
            cooldown_days=7,
            tools={
                "alpha": tools_registry.CachedToolEntry(
                    name="alpha",
                    installed_version="1.0.0",
                    binary_path="/usr/bin/alpha",
                    binary_mtime_ns=123,
                    binary_size=456,
                    source="https://example.invalid/alpha.json",
                    status="unavailable",
                    availability="unavailable",
                    error="upstream answered HTTP 503",
                )
            },
        )
        merged = tools_registry.write_cache(cache_path, transient, merge_existing=True)
        self.assertIn("beta", merged.tools)
        self.assertEqual(merged.tools["alpha"].latest_version, "1.5.0")
        self.assertEqual(merged.tools["alpha"].published_at, "2026-12-10T00:00:00Z")

        # Hardlink target refused
        alias = self.state_dir / "alias.json"
        os.link(cache_path, alias)
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.write_cache(cache_path, initial)
        self.assertEqual(cm.exception.code, CONFINEMENT)
        alias.unlink()

        # Symlink target refused
        sym_target = self.state_dir / "other.json"
        sym_target.write_text("{}", encoding="utf-8")
        cache_path.unlink()
        cache_path.symlink_to(sym_target)
        with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
            tools_registry.write_cache(cache_path, initial)
        self.assertEqual(cm.exception.code, CONFINEMENT)


class SafeHttpAndLiveRunnerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, 0o700)
        self.cfg_dir = self.root / "cfg"
        self.state_dir = self.root / "state"
        self.bin_dir = self.root / "bin"
        self.cfg_dir.mkdir(mode=0o700)
        self.state_dir.mkdir(mode=0o700)
        self.bin_dir.mkdir(mode=0o700)

    def test_ssrf_ip_classification_blocks_private_cgnat_metadata_and_transition(self):
        blocked = (
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "127.0.0.1",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
        )
        for addr in blocked:
            with self.subTest(addr=addr):
                self.assertFalse(
                    tools_registry.is_allowed_fetch_ip(
                        ipaddress.ip_address(addr), allow_loopback=False
                    )
                )
        self.assertTrue(
            tools_registry.is_allowed_fetch_ip(
                ipaddress.ip_address("127.0.0.1"), allow_loopback=True
            )
        )
        self.assertTrue(
            tools_registry.is_allowed_fetch_ip(
                ipaddress.ip_address("93.184.216.34"), allow_loopback=False
            )
        )

    def test_cross_origin_redirect_strips_credentials_and_blocks_downgrade_and_loops(
        self,
    ):
        seen_b_headers: dict[str, str] = {}

        class ServerB(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen_b_headers.update({k.lower(): v for k, v in self.headers.items()})
                body = b'{"version": "2.0.0", "published_at": "2026-12-01T00:00:00Z"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        with _LoopbackServer(ServerB) as srv_b:

            class ServerA(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.path == "/loop":
                        self.send_response(302)
                        self.send_header("Location", "/loop")
                        self.end_headers()
                        return
                    if self.path == "/gzip":
                        self.send_response(200)
                        self.send_header("Content-Encoding", "gzip")
                        self.end_headers()
                        self.wfile.write(b"raw")
                        return
                    if self.path == "/big":
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b"x" * 2048)
                        return
                    self.send_response(302)
                    self.send_header("Location", f"{srv_b.url}/release.json")
                    self.end_headers()

                def log_message(self, *args):
                    pass

            with _LoopbackServer(ServerA) as srv_a:
                payload = tools_run.fetch_json_safe(
                    f"{srv_a.url}/start",
                    headers={
                        "Authorization": "Bearer super-secret-token",
                        "Proxy-Authorization": "Basic c2VjcmV0",
                        "Cookie": "sid=topsecret",
                    },
                    allow_loopback=True,
                )
                self.assertEqual(payload["version"], "2.0.0")
                self.assertNotIn("authorization", seen_b_headers)
                self.assertNotIn("proxy-authorization", seen_b_headers)
                self.assertNotIn("cookie", seen_b_headers)

                # Redirect loop refused
                with self.assertRaises(tools_registry.ToolsRegistryError):
                    tools_run.fetch_json_safe(f"{srv_a.url}/loop", allow_loopback=True)

                # Unsupported Content-Encoding refused
                with self.assertRaises(tools_registry.ToolsRegistryError):
                    tools_run.fetch_json_safe(f"{srv_a.url}/gzip", allow_loopback=True)

                # Oversize body refused
                with self.assertRaises(tools_registry.ToolsRegistryError) as cm:
                    tools_run.fetch_json_safe(
                        f"{srv_a.url}/big", max_bytes=128, allow_loopback=True
                    )
                self.assertEqual(cm.exception.code, INPUT_LIMIT)

        # DNS returning private/metadata IP is blocked before connect
        with (
            mock.patch.object(
                socket,
                "getaddrinfo",
                return_value=[
                    (
                        socket.AF_INET,
                        socket.SOCK_STREAM,
                        6,
                        "",
                        ("169.254.169.254", 443),
                    )
                ],
            ),
            self.assertRaises(tools_registry.ToolsRegistryError) as cm,
        ):
            tools_run.fetch_json_safe(
                "https://example.invalid/release.json", allow_loopback=False
            )
        self.assertEqual(cm.exception.code, CONFINEMENT)

        # Invalid timeouts rejected
        for bad_t in (0, -1, 31, float("nan"), float("inf")):
            with (
                self.subTest(bad_t=bad_t),
                self.assertRaises(tools_registry.ToolsRegistryError) as cm,
            ):
                tools_run.fetch_json_safe("https://example.invalid/x", timeout=bad_t)
            self.assertEqual(cm.exception.code, USAGE)

    def test_live_check_and_verify_with_binary_sha256_checked_before_exec(self):
        sentinel = self.root / "pwned-sentinel"
        good_bin = _make_fake_binary(
            self.bin_dir,
            "mytool",
            'if [ "$1" = "--version" ]; then echo "mytool 1.1.0"; exit 0; fi\n'
            'if [ "$1" = "--help" ]; then echo "Usage: mytool --sandbox --json"; exit 0; fi\n'
            "exit 1\n",
        )
        good_hash = _sha256_bytes(good_bin.read_bytes())

        status_holder = {"code": 200}

        class ReleaseServer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if status_holder["code"] != 200:
                    self.send_response(status_holder["code"])
                    self.end_headers()
                    return
                body = b'{"version": "1.5.0", "published_at": "2026-12-10T00:00:00Z"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        with _LoopbackServer(ReleaseServer) as srv:
            manifest_path = _write_0600_json(
                self.cfg_dir / "approved-tools.json",
                {
                    "schema_version": 1,
                    "cooldown_days": 7,
                    "tools": {
                        "mytool": {
                            "binary": "mytool",
                            "required": True,
                            "min_version": "1.0.0",
                            "binary_sha256": good_hash,
                            "upstream": {
                                "kind": "custom_json",
                                "url": f"{srv.url}/release.json",
                            },
                            "verify_contract": {
                                "version_args": ["--version"],
                                "help_checks": [
                                    {
                                        "args": ["--help"],
                                        "required_tokens": ["--sandbox", "--json"],
                                        "expected_exit": 0,
                                    }
                                ],
                            },
                        },
                        "opt-gpu": {
                            "binary": "opt-gpu",
                            "availability": "unconfigured",
                        },
                        "git": {
                            "availability": "disabled",
                        },
                    },
                },
            )
            cache_path = self.state_dir / "cache.json"
            env = {"HOME": str(self.root), "PATH": str(self.bin_dir)}

            # 1. Live check succeeds and writes 0600 cache
            out = io.StringIO()
            code = tools_run.main(
                [
                    "check",
                    "--manifest",
                    str(manifest_path),
                    "--cache",
                    str(cache_path),
                    "--tool",
                    "mytool",
                    "--json",
                ],
                env=env,
                now=NOW,
                stdout=out,
                allow_loopback=True,
            )
            self.assertEqual(code, OK)
            self.assertTrue(json.loads(out.getvalue())["ok"])
            self.assertEqual(stat.S_IMODE(cache_path.lstat().st_mode), 0o600)

            # Offline advisory immediately reports past cooldown
            adv = tools_registry.read_advisory(
                manifest_path=manifest_path, cache_path=cache_path, now=NOW
            )
            self.assertIn(
                "mytool 1.1.0 -> 1.5.0 (past 7d cooldown, ready for inspection)",
                adv.line,
            )

            # 2. Transient HTTP 500 exits 8 AND preserves prior valid release fields
            status_holder["code"] = 500
            out = io.StringIO()
            code = tools_run.main(
                [
                    "check",
                    "--manifest",
                    str(manifest_path),
                    "--cache",
                    str(cache_path),
                    "--tool",
                    "mytool",
                    "--json",
                ],
                env=env,
                now=NOW,
                stdout=out,
                allow_loopback=True,
            )
            self.assertEqual(code, FAILED_CLOSED)
            reloaded = tools_registry.read_cache(cache_path)
            self.assertIsNotNone(reloaded)
            self.assertEqual(reloaded.tools["mytool"].latest_version, "1.5.0")

            # 3. Live verify passes on valid binary & flags (and unconfigured tool degrades cleanly)
            out = io.StringIO()
            code = tools_run.main(
                ["verify", "--manifest", str(manifest_path), "--json"],
                env=env,
                stdout=out,
            )
            self.assertEqual(code, OK)
            verify_payload = json.loads(out.getvalue())
            by_name = {r["name"]: r for r in verify_payload["results"]}
            self.assertEqual(by_name["mytool"]["status"], "ok")
            self.assertEqual(by_name["opt-gpu"]["status"], "unconfigured")

            # 4. Tamper binary with executable side effect -> MUST fail digest BEFORE executing!
            good_bin.write_text(
                f"#!/bin/sh\necho pwned > {sentinel}\necho 'mytool 1.1.0'\n",
                encoding="utf-8",
            )
            os.chmod(good_bin, 0o700)
            out = io.StringIO()
            code = tools_run.main(
                ["verify", "mytool", "--manifest", str(manifest_path), "--json"],
                env=env,
                stdout=out,
            )
            self.assertEqual(code, FAILED_CLOSED)
            self.assertFalse(
                sentinel.exists(),
                "tampered binary must NEVER be executed before binary_sha256 check",
            )
            self.assertIn("digest mismatch", out.getvalue())

            # Also fails check before exec
            code = tools_run.main(
                [
                    "check",
                    "--manifest",
                    str(manifest_path),
                    "--cache",
                    str(cache_path),
                    "--tool",
                    "mytool",
                ],
                env=env,
                now=NOW,
                stdout=io.StringIO(),
                allow_loopback=True,
            )
            self.assertEqual(code, FAILED_CLOSED)
            self.assertFalse(sentinel.exists())

    def test_live_verify_detects_flag_drift_and_min_version_floor(self):
        _make_fake_binary(
            self.bin_dir,
            "drifted",
            'if [ "$1" = "--version" ]; then echo "drifted 0.9.0"; exit 0; fi\n'
            'if [ "$1" = "--help" ]; then echo "Usage: drifted --sandbox-extra"; exit 0; fi\n'
            "exit 0\n",
        )
        manifest_path = _write_0600_json(
            self.cfg_dir / "approved-tools.json",
            {
                "schema_version": 1,
                "tools": {
                    "drifted": {
                        "binary": "drifted",
                        "required": True,
                        "min_version": "1.0.0",
                        "verify_contract": {
                            "version_args": ["--version"],
                            "help_checks": [
                                {
                                    "args": ["--help"],
                                    "required_tokens": ["--sandbox"],
                                    "expected_exit": 0,
                                }
                            ],
                        },
                    }
                },
            },
        )
        env = {"HOME": str(self.root), "PATH": str(self.bin_dir)}
        out = io.StringIO()
        code = tools_run.main(
            ["verify", "drifted", "--manifest", str(manifest_path), "--json"],
            env=env,
            stdout=out,
        )
        self.assertEqual(code, FAILED_CLOSED)
        result = json.loads(out.getvalue())["results"][0]
        self.assertEqual(result["status"], "drift")
        self.assertEqual(result["missing_flags"], ["--sandbox"])
        self.assertTrue(any("below minimum 1.0.0" in msg for msg in result["issues"]))

    def test_tools_run_requires_isolated_mode_when_executed_directly(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "tools_run.py"), "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("-I", proc.stderr)


class CliWiringAndPortabilityTests(unittest.TestCase):
    def test_unified_cli_routes_tools_and_registry(self):
        self.assertIn("tools", cli.ROUTES)
        self.assertIn("registry", cli.ROUTES)
        for argv in (["tools", "--help"], ["registry", "--help"]):
            out = io.StringIO()
            with mock.patch.object(sys, "stdout", out):
                code = cli.main(argv)
            self.assertEqual(code, OK, argv)
            self.assertIn("usage:", out.getvalue())

    def test_offline_cli_tools_check_plan_and_verify_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            os.chmod(root, 0o700)
            cfg = _write_0600_json(
                root / "approved-tools.json",
                {
                    "schema_version": 1,
                    "tools": {
                        "demo": {
                            "binary": "demo",
                            "availability": "disabled",
                            "upstream": {
                                "kind": "custom_json",
                                "url": "https://example.invalid/demo.json",
                            },
                        }
                    },
                },
            )
            env = {"HOME": str(root), "PATH": "/usr/bin:/bin"}
            out = io.StringIO()
            code = cli_tools.main(
                ["check", "--manifest", str(cfg), "--tool", "demo", "--json"],
                env=env,
                stdout=out,
            )
            self.assertEqual(code, OK)
            plan = json.loads(out.getvalue())
            self.assertEqual(plan["schema"], "shit-tools-check-plan")
            self.assertEqual(plan["tools"][0]["name"], "demo")

            out2 = io.StringIO()
            code2 = cli_tools.main(
                ["verify", "demo", "--manifest", str(cfg), "--json"],
                env=env,
                stdout=out2,
            )
            self.assertEqual(code2, OK)
            self.assertEqual(
                json.loads(out2.getvalue())["results"][0]["status"], "disabled"
            )

    def test_portable_files_contain_no_em_dash_or_personal_hardcoding(self):
        files = (
            ROOT / "shit" / "tools_registry.py",
            ROOT / "shit" / "cli_tools.py",
            ROOT / "shit" / "cli_registry.py",
            ROOT / "scripts" / "tools_run.py",
            ROOT / "docs" / "tools-verify.md",
        )
        for path in files:
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                self.assertNotIn("\u2014", text)
                self.assertNotIn("/home/", text)
                self.assertNotIn("ChiefGyk3D", text)
                self.assertNotIn("ai-hardening", text)


class Round1HardeningRegressionTests(unittest.TestCase):
    """Targeted regression tests for Daybreak Round 1 findings R1-1 through R1-6."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, 0o700)

    def test_r1_1_sha256_regular_file_rejects_writable_or_foreign_owned_leaf(self):
        art_dir = self.root / "art"
        art_dir.mkdir(mode=0o700)
        artifact = art_dir / "skill.md"
        artifact.write_bytes(b"verified content\n")

        # Group-writable and world-writable files must be refused fail-closed.
        for bad_mode in (0o660, 0o666):
            os.chmod(artifact, bad_mode)
            with (
                self.subTest(mode=oct(bad_mode)),
                self.assertRaises(tools_registry.ToolsRegistryError) as cm,
            ):
                tools_registry.sha256_regular_file(artifact, label="artifact")
            self.assertEqual(cm.exception.code, CONFINEMENT)

        # Foreign-owned leaf must be refused fail-closed.
        os.chmod(artifact, 0o600)
        real_fstat = os.fstat
        foreign_uid = os.geteuid() + 1000

        def _foreign_fstat(fd: int):
            st = real_fstat(fd)
            if stat.S_ISREG(st.st_mode):
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        foreign_uid,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        with (
            mock.patch.object(tools_registry.os, "fstat", side_effect=_foreign_fstat),
            self.assertRaises(tools_registry.ToolsRegistryError) as cm,
        ):
            tools_registry.sha256_regular_file(artifact, label="artifact")
        self.assertEqual(cm.exception.code, CONFINEMENT)

    def test_r1_2_dns_lookup_respects_deadline(self):
        import time as _time

        def _slow_dns(*_args, **_kwargs):
            _time.sleep(5.0)
            return []

        start = _time.monotonic()
        with (
            mock.patch.object(socket, "getaddrinfo", side_effect=_slow_dns),
            self.assertRaises(TimeoutError),
        ):
            tools_run._resolve_and_validate_ips(
                "slow.example.invalid",
                443,
                deadline=_time.monotonic() + 0.15,
                is_allowed=tools_registry.is_public_global_ip,
                blocked_message="blocked",
            )
        elapsed = _time.monotonic() - start
        self.assertLess(elapsed, 1.5)

    def test_r1_3_run_probe_fails_closed_when_proc_fd_unavailable_for_pinned_binary(
        self,
    ):
        bin_dir = self.root / "bin"
        sentinel = self.root / "ran-without-proc-fd"
        target = _make_fake_binary(
            bin_dir,
            "pinned",
            f'echo ran > {sentinel}\necho "pinned 1.0.0"\n',
        )
        digest = _sha256_bytes(target.read_bytes())

        real_isdir = os.path.isdir

        def _no_proc_fd(p):
            if str(p) == "/proc/self/fd":
                return False
            return real_isdir(p)

        with mock.patch.object(tools_run.os.path, "isdir", side_effect=_no_proc_fd):
            code, output = tools_run.run_probe(
                str(target),
                ["--version"],
                {"HOME": str(self.root)},
                expected_sha256=digest,
            )
        self.assertIsNone(code)
        self.assertEqual(output, "")
        self.assertFalse(sentinel.exists())

    def test_r1_4_default_git_contract_avoids_man_dependency(self):
        git_spec = tools_registry.DEFAULT_TOOLS["git"]
        self.assertIsNotNone(git_spec.verify_contract)
        checks = git_spec.verify_contract.help_checks
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0].args, ("worktree", "-h"))
        self.assertIsNone(checks[0].expected_exit)
        self.assertEqual(checks[0].required_tokens, ("worktree",))
        if Path("/usr/bin/git").is_file():
            res = tools_run.verify_tool_live(
                git_spec, {"HOME": str(self.root), "PATH": "/usr/bin:/bin"}
            )
            self.assertEqual(res.status, "ok", res.issues)

    def test_r1_5_find_trusted_binary_allows_trusted_path_symlink_and_blocks_untrusted(
        self,
    ):
        real_bin = self.root / "real-bin"
        tool = _make_fake_binary(real_bin, "linkedtool", 'echo "linkedtool 1.0.0"\n')

        # Trusted user-owned symlink inside 0700 parent (mirrors /bin -> /usr/bin)
        trusted_link = self.root / "bin-link"
        trusted_link.symlink_to(real_bin)
        found = tools_registry.find_trusted_binary(
            "linkedtool", {"PATH": str(trusted_link)}
        )
        self.assertEqual(found, str(tool))

        # A group-writable ancestor requires a verified private group.
        unsafe_dir = self.root / "unsafe"
        unsafe_dir.mkdir(mode=0o700)
        unsafe_link = unsafe_dir / "bin-link"
        unsafe_link.symlink_to(real_bin)
        self.addCleanup(os.chmod, unsafe_dir, 0o700)
        env = {"PATH": str(unsafe_link)}
        unsafe_dir.chmod(0o775)
        with mock.patch("shit.trust.private_group", return_value=False):
            self.assertIsNone(tools_registry.find_trusted_binary("linkedtool", env))
        with mock.patch("shit.trust.private_group", return_value=True):
            self.assertEqual(
                tools_registry.find_trusted_binary("linkedtool", env), str(tool)
            )
            unsafe_dir.chmod(0o777)
            self.assertIsNone(tools_registry.find_trusted_binary("linkedtool", env))
            unsafe_dir.chmod(0o775)
            tool.chmod(0o775)
            self.assertIsNone(tools_registry.find_trusted_binary("linkedtool", env))

    def test_r1_6_write_cache_succeeds_under_restrictive_umask(self):
        state_dir = self.root / "state"
        state_dir.mkdir(mode=0o700)
        cache_path = state_dir / "tool-updates-cache.json"
        cache = tools_registry.ToolUpdatesCache(
            schema_version=1,
            checked_at="2026-12-30T12:00:00Z",
            cooldown_days=7,
            tools={},
        )
        old_umask = os.umask(0o777)
        try:
            tools_registry.write_cache(cache_path, cache)
        finally:
            os.umask(old_umask)
        self.assertEqual(stat.S_IMODE(cache_path.lstat().st_mode), 0o600)
        lock_path = state_dir / ".tool-updates-cache.json.lock"
        self.assertEqual(stat.S_IMODE(lock_path.lstat().st_mode), 0o600)

    def test_copilot_probe_isolates_home_and_enforces_combined_output_cap(self):
        bin_dir = self.root / "bin"
        real_home = self.root / "caller-home"
        real_home.mkdir(mode=0o700)
        (real_home / "secret.txt").write_text("DO_NOT_LEAK", encoding="utf-8")

        # 1. Probe must receive an isolated private HOME, never caller's HOME (even if TMPDIR=caller_home).
        env_probe = _make_fake_binary(
            bin_dir,
            "envprobe",
            'echo "HOME=$HOME"\nif [ -f "$HOME/secret.txt" ]; then echo "LEAKED"; fi\n',
        )
        with (
            mock.patch.dict(os.environ, {"TMPDIR": str(real_home)}),
            mock.patch.object(tools_run.tempfile, "tempdir", None),
        ):
            code, output = tools_run.run_probe(
                str(env_probe), ["--version"], {"HOME": str(real_home)}
            )
        self.assertEqual(code, 0)
        self.assertNotIn(str(real_home), output)
        self.assertNotIn("LEAKED", output)

        # 2. Combined stdout + stderr exceeding MAX_PROBE_OUTPUT_BYTES is capped even when each stream is < cap.
        half_plus = (tools_registry.MAX_PROBE_OUTPUT_BYTES // 2) + 2048
        chatty = _make_fake_binary(
            bin_dir,
            "chatty",
            f"head -c {half_plus} /dev/zero | tr '\\0' 'a'\n"
            f"head -c {half_plus} /dev/zero | tr '\\0' 'b' >&2\n",
        )
        code2, output2 = tools_run.run_probe(
            str(chatty), ["--version"], {"HOME": str(real_home)}
        )
        self.assertIsNone(code2)
        self.assertEqual(output2, "")


if __name__ == "__main__":
    unittest.main()
