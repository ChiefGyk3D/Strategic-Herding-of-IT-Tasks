"""Standalone audit ledger, checkpoint and CLI behavior (issue #363)."""

import contextlib
import io
import itertools
import json
import stat
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401

from shit import audit_chain as chain
from shit import cli


class AuditChain(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.ledger = Path(directory.name) / "audit.jsonl"
        chain.init_ledger(self.ledger)

    def test_explicit_init_and_reset(self):
        checkpoint = Path(str(self.ledger) + ".checkpoint.json")
        self.assertEqual(chain.verify(self.ledger), {"seq": 0, "entry_hash": "0" * 64})
        trusted = self.append(1)
        with self.assertRaises(chain.AuditChainError):
            chain.init_ledger(self.ledger)
        self.assertEqual(chain.verify(self.ledger)["seq"], 1)
        self.ledger.unlink()
        with self.assertRaises(chain.AuditChainError):
            chain.init_ledger(self.ledger)
        self.assertFalse(self.ledger.exists())
        checkpoint.unlink()
        with self.assertRaises(chain.AuditChainError):
            self.append(2)
        self.assertEqual(
            self.command("append", "--event", "review", "--actor", "worker")[:2],
            (2, ""),
        )
        self.assertFalse(self.ledger.exists())
        self.assertFalse(checkpoint.exists())
        code, out, err = self.command("init")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), chain.verify(self.ledger))
        self.append(2)
        with self.assertRaisesRegex(chain.AuditChainError, "anchor mismatch"):
            chain.verify(self.ledger, anchor_seq=1, anchor_hash=trusted["entry_hash"])
        checkpoint.unlink()
        self.assertEqual(self.command("init")[:2], (2, ""))
        self.assertFalse(checkpoint.exists())

    def test_append_limits_before_serialization(self):
        deep = []
        for _ in range(40):
            deep = [deep]
        for value in (
            "a" * 16385,
            ["é" * 1024] * 9,
            {str(i): i for i in range(1025)},
            deep,
            [None] * 20000,
            1 << 100000,
        ):
            with (
                mock.patch.object(chain, "_encode", side_effect=AssertionError),
                self.assertRaises(chain.AuditChainError),
            ):
                chain.append(self.ledger, "review", "worker", {"v": value})
        self.assertEqual(chain.verify(self.ledger)["seq"], 0)

    def test_ledger_byte_budget(self):
        self.append(1)
        before = self.ledger.read_bytes()
        with mock.patch.object(chain, "MAX_LEDGER_BYTES", len(before)):
            self.assertEqual(chain.verify(self.ledger)["seq"], 1)
            with self.assertRaises(chain.AuditChainError):
                self.append(2)
            self.assertEqual(self.ledger.read_bytes(), before)
        with mock.patch.object(chain, "MAX_LEDGER_BYTES", len(before) - 1):
            self.assert_corrupt(before)
            self.assertEqual(self.command("export")[:2], (2, ""))

    def test_sealed_segments_across_batches(self):
        with (
            mock.patch.object(chain, "_SEGMENT_BATCH", 2),
            mock.patch.object(chain, "MAX_LEDGER_BYTES", 350),
            mock.patch.object(chain.os, "listdir", side_effect=AssertionError),
        ):
            rows = [
                chain.append(self.ledger, "review", "worker", rotate=True)
                for _ in range(6)
            ]
            self.assertEqual(chain.export_since(self.ledger), rows)
            extra = Path(str(self.ledger) + ".sealed.z")
            extra.touch(mode=0o600)
            with self.assertRaisesRegex(chain.AuditChainError, "invalid sealed"):
                chain.verify(self.ledger)
            with self.assertRaisesRegex(chain.AuditChainError, "invalid sealed"):
                self.append(7)

    def test_export_byte_budget(self):
        first = self.append(1)
        size = self.ledger.stat().st_size
        self.append(2)
        with mock.patch.object(chain, "MAX_EXPORT_BYTES", size):
            self.assertEqual(chain.export_since(self.ledger, limit=1), [first])
            with self.assertRaises(chain.AuditChainError):
                chain.export_since(self.ledger)
            self.assertEqual(self.command("export")[:2], (2, ""))
            self.assertEqual(chain.verify(self.ledger)["seq"], 2)

    def append(self, number):
        return chain.append(self.ledger, "review", "worker", {"number": number})

    def test_sequence_links_checkpoint_and_incremental_export(self):
        rows = [self.append(i) for i in range(3)]
        self.assertEqual(stat.S_IMODE(self.ledger.stat().st_mode), 0o600)
        self.assertEqual(
            [json.loads(line) for line in self.ledger.read_bytes().splitlines()], rows
        )
        self.assertEqual([row["seq"] for row in rows], [1, 2, 3])
        self.assertEqual(rows[0]["prev_hash"], "0" * 64)
        for previous, current in itertools.pairwise(rows):
            self.assertEqual(current["prev_hash"], previous["entry_hash"])
        tip = {"seq": 3, "entry_hash": rows[-1]["entry_hash"]}
        self.assertEqual(chain.verify(self.ledger), tip)
        self.assertEqual(chain.checkpoint(self.ledger), tip)
        self.assertEqual(chain.export_since(self.ledger), rows)
        self.assertEqual(chain.export_since(self.ledger, after_seq=1), rows[1:])
        self.assertEqual(chain.export_since(self.ledger, after_seq=3), [])

    def test_cli_anchor_detects_replacement_and_rollback_of_both_files(self):
        self.append(1)
        trusted = self.append(2)
        flags = ("--anchor-seq", "2", "--anchor-hash", trusted["entry_hash"])
        for action in ("verify", "export"):
            code, _, err = self.command(action, *flags)
            self.assertEqual(code, 0, err)
            for partial in (flags[:2], flags[2:]):
                self.assertEqual(self.command(action, *partial)[:2], (2, ""))

        self.append(3)
        self.assertEqual(self.command("verify", *flags)[0], 0)
        other = self.ledger.with_name("other.jsonl")
        chain.init_ledger(other)
        for number in (3, 4):
            chain.append(other, "review", "worker", {"number": number})
            for suffix in ("", ".checkpoint.json"):
                Path(str(self.ledger) + suffix).write_bytes(
                    Path(str(other) + suffix).read_bytes()
                )
            self.assertEqual(chain.verify(self.ledger)["seq"], number - 2)
            for action in ("verify", "export"):
                self.assertEqual(self.command(action, *flags)[:2], (2, ""))

    def test_anchor_beyond_tip_or_export_page(self):
        first, second = self.append(1), self.append(2)
        for action in (chain.verify, chain.export_since):
            with self.assertRaises(chain.AuditChainError):
                action(self.ledger, anchor_seq=3, anchor_hash=second["entry_hash"])
        anchor = {"anchor_seq": 2, "anchor_hash": second["entry_hash"]}
        self.assertEqual(chain.export_since(self.ledger, limit=1, **anchor), [first])
        with self.assertRaises(chain.AuditChainError):
            chain.export_since(
                self.ledger, limit=1, anchor_seq=2, anchor_hash=first["entry_hash"]
            )
        self.append(3)
        self.ledger.write_bytes(
            self.ledger.read_bytes().replace(b'"number":3', b'"number":4')
        )
        self.assertEqual(self.command("export", "--limit", "1")[:2], (2, ""))

    def test_invalid_anchor(self):
        digest = self.append(1)["entry_hash"]
        for seq, value in (
            (True, digest),
            (1.0, digest),
            (0, digest),
            (None, digest),
            (1, None),
            (1, 1),
            (1, "A" * 64),
            (1, "g" * 64),
            (1, digest[:-1]),
        ):
            with (
                self.subTest(seq=seq, value=value),
                self.assertRaisesRegex(chain.AuditChainError, "invalid audit anchor"),
            ):
                chain.verify(self.ledger, anchor_seq=seq, anchor_hash=value)

    def test_export_cursor_ahead(self):
        for i in range(7):
            self.append(i)
        with self.assertRaisesRegex(
            chain.AuditChainError, "export cursor ahead of ledger tip"
        ):
            chain.export_since(self.ledger, 10)

    def test_cli_export_pages_and_limits(self):
        rows = [self.append(i) for i in range(5)]
        for cursor in (0, 2, 4, 5):
            code, out, err = self.command(
                "export", "--after-seq", str(cursor), "--limit", "2"
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out), rows[cursor : cursor + 2])
        self.assertEqual(chain.export_since(self.ledger, limit=10_000), rows)
        for value in (0, -1, 10_001, True, 1.0, "1", None):
            with self.subTest(limit=value), self.assertRaises(chain.AuditChainError):
                chain.export_since(self.ledger, limit=value)
        for value in ("0", "-1", "10001", "1.5"):
            self.assertEqual(self.command("export", "--limit", value)[:2], (2, ""))

    def assert_corrupt(self, data):
        self.ledger.write_bytes(data)
        for action in (chain.verify, chain.checkpoint, chain.export_since):
            with (
                self.subTest(action=action.__name__),
                self.assertRaises(chain.AuditChainError),
            ):
                action(self.ledger)
        with self.assertRaises(chain.AuditChainError):
            self.append(4)
        self.assertEqual(self.ledger.read_bytes(), data)

    def test_one_byte_edit_before_export_cursor(self):
        self.append(1)
        self.append(2)
        original = self.ledger.read_bytes()
        edited = original.replace(b"worker", b"Worker", 1)
        self.assertNotEqual(original, edited)
        self.assert_corrupt(edited)
        with self.assertRaises(chain.AuditChainError):
            chain.export_since(self.ledger, after_seq=1)

    def test_missing_middle_line(self):
        for i in range(3):
            self.append(i)
        first, _, last = self.ledger.read_bytes().splitlines(keepends=True)
        self.assert_corrupt(first + last)

    def test_valid_prefix_behind_automatic_checkpoint(self):
        self.append(1)
        prefix = self.ledger.read_bytes()
        self.append(2)
        self.assert_corrupt(prefix)

    def test_duplicate_key_with_same_value(self):
        self.append(1)
        self.assert_corrupt(b'{"seq":1,' + self.ledger.read_bytes()[1:])

    def test_oversized_line_with_unchanged_json_value(self):
        self.append(1)
        self.assert_corrupt(b" " * (16 * 1024) + self.ledger.read_bytes())

    def test_secret_key_refused_before_write(self):
        self.append(1)
        before = self.ledger.read_bytes()
        with self.assertRaises(chain.AuditChainError):
            chain.append(self.ledger, "review", "worker", {"password": "sample"})
        self.assertEqual(self.ledger.read_bytes(), before)

    def test_symlink_refused(self):
        self.append(1)
        before = self.ledger.read_bytes()
        target = self.ledger.with_suffix(".original")
        self.ledger.rename(target)
        self.ledger.symlink_to(target)
        with self.assertRaises(chain.AuditChainError):
            chain.verify(self.ledger)
        with self.assertRaises(chain.AuditChainError):
            self.append(2)
        self.assertEqual(target.read_bytes(), before)

    def test_shared_mode_refused(self):
        self.append(1)
        self.ledger.chmod(0o644)
        with self.assertRaises(chain.AuditChainError):
            chain.verify(self.ledger)
        with self.assertRaises(chain.AuditChainError):
            self.append(2)

    def test_concurrent_writers_preserve_every_event(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            rows = list(pool.map(self.append, range(100), timeout=20))
        self.assertEqual(chain.verify(self.ledger)["seq"], 100)
        saved = chain.export_since(self.ledger)
        self.assertEqual(saved, sorted(rows, key=lambda row: row["seq"]))
        self.assertCountEqual([row["detail"]["number"] for row in saved], range(100))

    def command(self, action, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(
                ["audit-chain", action, "--ledger", str(self.ledger), "--json", *args]
            )
        return code, out.getvalue(), err.getvalue()

    def test_cli_rejected_detail_is_private_and_does_not_append(self):
        self.append(1)
        before = self.ledger.read_bytes()
        for detail in (
            '{"key":"sample","key":"duplicate"}',
            '{"password":"sample"}',
            "sample",
        ):
            with self.subTest(detail=detail):
                code, out, err = self.command(
                    "append",
                    "--event",
                    "review",
                    "--actor",
                    "worker",
                    "--detail",
                    detail,
                )
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err)
                self.assertNotIn("sample", err)
                self.assertEqual(self.ledger.read_bytes(), before)

    def test_cli_round_trip_and_failure(self):
        self.append(1)
        code, out, err = self.command(
            "append",
            "--event",
            "review",
            "--actor",
            "worker",
            "--detail",
            '{"number":2}',
        )
        self.assertEqual(code, 0, err)
        row = json.loads(out)
        self.assertEqual(row["detail"], {"number": 2})
        for action in ("verify", "checkpoint"):
            code, out, err = self.command(action)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["entry_hash"], row["entry_hash"])
        code, out, err = self.command("export", "--after-seq", "1")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [row])
        self.ledger.write_bytes(b"invalid-record\n")
        code, out, err = self.command("verify")
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err)
        self.assertNotIn("invalid-record", err)

    def test_nested_invalid_detail_never_changes_ledger(self):
        for value in (
            {"API_Key": 1},
            {"private-key": 1},
            {"AccessToken": 1},
            {"secret": 1},
            "a\0b",
            float("nan"),
            float("inf"),
            "a" * 16384,
        ):
            with self.assertRaises(chain.AuditChainError):
                chain.append(self.ledger, "event", "actor", {"nested": [value]})
        self.assertEqual(chain.verify(self.ledger)["seq"], 0)

    def test_checkpoint_mode_symlink_and_removal(self):
        self.append(1)
        anchor = Path(str(self.ledger) + ".checkpoint.json")
        self.assertEqual(stat.S_IMODE(anchor.stat().st_mode), 0o600)
        anchor.chmod(0o644)
        with self.assertRaises(chain.AuditChainError):
            chain.checkpoint(self.ledger)
        anchor.chmod(0o600)
        saved = anchor.with_suffix(".saved")
        anchor.rename(saved)
        with self.assertRaises(chain.AuditChainError):
            self.append(2)
        anchor.symlink_to(saved)
        with self.assertRaises(chain.AuditChainError):
            chain.verify(self.ledger)

    def test_missing_ledger_cannot_restart_behind_checkpoint(self):
        self.append(1)
        self.ledger.unlink()
        with self.assertRaises(chain.AuditChainError):
            self.append(2)
        self.assertFalse(self.ledger.exists())

    def test_directory_mode_and_symlink(self):
        self.append(1)
        parent = self.ledger.parent
        parent.chmod(0o755)
        with self.assertRaises(chain.AuditChainError):
            chain.verify(self.ledger)
        parent.chmod(0o700)
        alias = parent / "alias"
        alias.symlink_to(parent, target_is_directory=True)
        with self.assertRaises(chain.AuditChainError):
            chain.verify(alias / self.ledger.name)

    def test_default_export_matches_utf8_ledger(self):
        chain.append(self.ledger, "review", "worker", {"note": "café"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["audit-chain", "export", "--ledger", str(self.ledger)])
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue().encode(), self.ledger.read_bytes())

    def test_noncanonical_or_truncated_line(self):
        self.append(1)
        line = self.ledger.read_bytes()
        self.assert_corrupt(b" " + line)
        self.assert_corrupt(line[:-1])
