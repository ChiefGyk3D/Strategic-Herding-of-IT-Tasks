"""Exercise the optional local usage state through the public clamp function."""

import fcntl
import json
import os
import stat
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import _bootstrap  # noqa: F401

from shit.highwater import _locked_parent, clamp


class HighWater(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "private" / "usage.json"

    def update(self, value, reset=2000, now=1000, **kwargs):
        return clamp(self.path, "alpha", "weekly", value, reset, now, **kwargs)

    def row(self):
        return json.loads(self.path.read_bytes())["alpha:weekly"]

    def test_jitter_does_not_walk_anchor(self):
        self.assertEqual(self.update(38), 38)
        self.assertEqual(self.update(6), 38)
        self.assertEqual(self.update(6, 1940), 38)
        self.assertEqual(self.update(45, 2060, 1010), 45)
        self.assertEqual(
            self.row(), {"used_pct": 45, "resets_at": 2000, "updated_at": 1010}
        )
        self.assertEqual(self.update(6, 2061), 6)
        self.assertEqual(self.update(99, 2000), 6)
        self.assertEqual(self.row()["resets_at"], 2061)
        self.assertEqual(self.update(2, 2062, jitter_seconds=0), 2)

    def test_expired_anchor_allows_lower_even_inside_jitter(self):
        self.update(38)
        self.assertEqual(self.update(6, 2001, now=2000), 6)
        self.assertEqual(self.row()["resets_at"], 2001)

    def test_no_usable_reset_or_preview_does_not_create_directory(self):
        for reset in (None, 999, 1000, float("inf"), float("nan")):
            self.assertEqual(self.update(12, reset), 12)
        self.assertEqual(self.update(38, persist=False), 38)
        self.assertFalse(self.path.parent.exists())
        self.update(38)
        before = self.path.read_bytes()
        self.assertEqual(self.update(6, None), 6)
        self.assertEqual(self.update(6, persist=False), 38)
        self.assertEqual(self.update(80, persist=False), 80)
        self.assertEqual(self.path.read_bytes(), before)

    def test_concurrent_readers_preserve_max_and_other_keys(self):
        with ThreadPoolExecutor(max_workers=12) as threads:
            list(threads.map(self.update, [38, 6, 70, 55, 99, 33, 1, 83] * 3))
        clamp(self.path, "alpha", "short", 7, 2000, 1000)
        clamp(self.path, "beta", "weekly", 8, 2000, 1000)
        self.assertEqual(self.update(6), 99)
        self.assertEqual(len(json.loads(self.path.read_bytes())), 3)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)

    def test_unsafe_files_and_directory_are_untouched(self):
        self.update(38)
        original = self.path.read_bytes()
        self.path.chmod(0o644)
        self.assertEqual(self.update(6), 6)
        self.path.chmod(0o600)
        self.path.parent.chmod(0o707)
        self.assertEqual(self.update(6), 6)
        self.path.parent.chmod(0o700)
        target = self.path.with_name("target")
        os.link(self.path, target)
        self.assertEqual(self.update(6), 6)
        self.path.unlink()
        self.path.symlink_to(target)
        self.assertEqual(self.update(6), 6)
        self.assertTrue(self.path.is_symlink())
        alias = self.path.parent.with_name("alias")
        alias.symlink_to(self.path.parent)
        self.assertEqual(clamp(alias / "target", "alpha", "weekly", 6, 2000, 1000), 6)
        self.assertEqual(target.read_bytes(), original)

    def test_bad_data_never_supplies_or_overwrites_a_value(self):
        self.update(38)
        valid = self.path.read_text()
        row = json.dumps(self.row())
        for bad in (
            valid.ljust(16385),
            "{",
            "[]",
            '{"alpha:weekly":{}}',
            valid.replace("38.0", "NaN"),
            valid.replace("38.0", "1e999"),
            valid.replace("38.0", "true"),
            valid.replace("38.0", "101"),
            valid.replace("38.0", '22,"used_pct":38'),
            valid[:-1] + ',"alpha:weekly":' + row + "}",
            valid[:-1] + ',"beta:other":' + row + "}",
        ):
            with self.subTest(size=len(bad)):
                self.path.write_text(bad)
                self.assertEqual(self.update(6), 6)
                self.assertEqual(self.path.read_text(), bad)

    def test_busy_lock_returns_snapshot(self):
        self.update(38)
        fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        start = time.monotonic()
        self.assertEqual(self.update(6), 6)
        self.assertLess(time.monotonic() - start, 1)

    def test_explicit_lock_timeout_retries_past_snapshot_deadline(self):
        with (
            patch("shit.highwater.time.monotonic", side_effect=[0, 0.5, 10]),
            patch("shit.highwater.time.sleep") as sleep,
            patch("shit.highwater.fcntl.flock", side_effect=BlockingIOError),
            self.assertRaises(BlockingIOError),
            _locked_parent(self.path, True, timeout=10),
        ):
            self.fail("busy directory lock was acquired")
        sleep.assert_called_once()

    def test_failed_writes_clean_up(self):
        with patch("shit.highwater.os.link", side_effect=OSError):
            self.assertEqual(self.update(38), 38)
        self.assertEqual(list(self.path.parent.iterdir()), [])
        self.update(38)
        with patch("shit.highwater.os.rename", side_effect=OSError):
            self.assertEqual(self.update(50), 50)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertEqual(self.row()["used_pct"], 38)
