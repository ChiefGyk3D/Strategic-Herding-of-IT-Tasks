import json
import os
import signal
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401

from shit import prune
from shit.errors import FAILED_CLOSED, ShitError


class SaveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix=".proof-235r1", dir=".")
        self.base = Path(self.tmp.name).resolve()
        self.project = self.base / "project"
        self.project.mkdir(mode=0o700)
        self.root = self.project / ".shit"
        self.root.mkdir(mode=0o700)
        with sqlite3.connect(self.root / "store.sqlite3") as conn:
            conn.execute("CREATE TABLE item (value TEXT)")
            conn.execute("INSERT INTO item VALUES ('saved')")
        (self.root / "record").write_text("record")
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.state = self.base / "state"
        self.env = mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(self.base)})
        self.env.start()

    def tearDown(self):
        os.close(self.fd)
        self.env.stop()
        self.tmp.cleanup()

    def save(self):
        return prune.save_project(prune.plan(self.fd), self.state)

    def test_state_overlapping_project_refused(self):
        (self.project / "state").mkdir(mode=0o700)
        for state in (self.project / "state", self.project, self.base):
            with self.subTest(state=state):
                with (
                    mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(state)}),
                    self.assertRaisesRegex(ValueError, "state directory.*project"),
                ):
                    prune.save_project(prune.plan(self.fd), state)
                self.assertEqual((self.root / "record").read_text(), "record")

    def test_missing_overlapping_state_creates_no_project_entries(self):
        for home in (self.project / "missing", self.root / "missing"):
            with self.subTest(home=home):
                before = sorted(
                    str(p.relative_to(self.project)) for p in self.project.rglob("*")
                )
                with (
                    mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(home)}),
                    self.assertRaisesRegex(ValueError, "state directory.*project"),
                ):
                    prune.save_project(prune.plan(self.fd), prune.state_directory())
                after = sorted(
                    str(p.relative_to(self.project)) for p in self.project.rglob("*")
                )
                self.assertEqual(after, before)

    def test_total_snapshot_and_free_space_refuse_before_save(self):
        entries = prune.plan(self.fd)
        with (
            mock.patch.object(prune, "MAX_SNAPSHOT_BYTES", 1),
            self.assertRaisesRegex(ValueError, "total byte limit"),
        ):
            prune.save_project(entries, self.state)
        with (
            mock.patch.object(prune, "SPACE_MARGIN", 10**30),
            self.assertRaisesRegex(ValueError, "insufficient free space"),
        ):
            prune.save_project(entries, self.state)
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertEqual((self.root / "record").read_text(), "record")

    def test_save_and_verify(self):
        saved = self.save()
        self.assertTrue(prune.verify_save(saved))
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE((saved / "payload" / "record").stat().st_mode), 0o600
        )
        with sqlite3.connect(saved / "payload" / "store.sqlite3") as conn:
            self.assertEqual(
                conn.execute("SELECT value FROM item").fetchone()[0], "saved"
            )

    def test_verify_refuses_fifo_without_blocking(self):
        for relative in ("manifest.json", "payload/record"):
            with self.subTest(relative=relative):
                saved = self.save()
                target = saved / relative
                target.unlink()
                os.mkfifo(target, 0o600)

                def timed_out(signum, frame):
                    raise TimeoutError("FIFO open blocked")

                previous = signal.signal(signal.SIGALRM, timed_out)
                signal.alarm(1)
                try:
                    with self.assertRaisesRegex(ValueError, "unsafe save file"):
                        prune.verify_save(saved)
                finally:
                    signal.alarm(0)
                    signal.signal(signal.SIGALRM, previous)

    def test_sqlite_saved_payload_is_backup_output(self):
        real_connect = sqlite3.connect

        class BackupConnection(sqlite3.Connection):
            def backup(self, target, **kwargs):
                super().backup(target, **kwargs)
                target.execute("INSERT INTO item VALUES ('backup-only')")
                target.commit()

        def connect(*args, **kwargs):
            if kwargs.get("uri") and "immutable=1" in str(args[0]):
                kwargs["factory"] = BackupConnection
            return real_connect(*args, **kwargs)

        with mock.patch.object(prune.store.sqlite3, "connect", side_effect=connect):
            saved = self.save()
        with real_connect(saved / "payload" / "store.sqlite3") as conn:
            values = conn.execute("SELECT value FROM item ORDER BY value").fetchall()
        self.assertEqual(values, [("backup-only",), ("saved",)])

    def test_byte_path_save_verify_and_unicode_cleanup(self):
        raw = b"odd-\xff"
        fd = os.open(
            os.fsencode(self.root) + b"/" + raw, os.O_WRONLY | os.O_CREAT, 0o600
        )
        os.write(fd, b"bytes")
        os.close(fd)
        saved = self.save()
        self.assertTrue(prune.verify_save(saved))
        manifest = json.loads((saved / "manifest.json").read_text())
        entry = next(e for e in manifest if e["path_hex"] == raw.hex())
        self.assertIn("\\udcff", entry["display"])
        with open(os.fsencode(saved / "payload") + b"/" + raw, "rb") as copy:
            self.assertEqual(copy.read(), b"bytes")
        original = prune.json.dumps

        def fail_manifest(value, **kwargs):
            if isinstance(value, list):
                raise UnicodeError("forced")
            return original(value, **kwargs)

        with (
            mock.patch.object(prune.json, "dumps", side_effect=fail_manifest),
            self.assertRaisesRegex(ValueError, "Unicode error"),
        ):
            self.save()
        self.assertEqual(list(self.state.iterdir()), [saved])

    def test_unicode_cleanup_preserves_unexpected_file_and_reports_path(self):
        original = prune.json.dumps

        def fail_with_foreign(value, **kwargs):
            if not isinstance(value, list):
                return original(value, **kwargs)
            partial = next(self.state.iterdir())
            (partial / "foreign").write_text("keep")
            raise UnicodeError("forced")

        with (
            mock.patch.object(prune.json, "dumps", side_effect=fail_with_foreign),
            self.assertRaises(ValueError) as caught,
        ):
            self.save()
        partial = next(self.state.iterdir())
        self.assertEqual((partial / "foreign").read_text(), "keep")
        self.assertIn(str(partial), str(caught.exception))

    def assert_manifest_payload(self, is_directory):
        source = self.root / "manifest.json"
        if is_directory:
            source.mkdir()
            (source / "nested").write_text("directory payload")
        else:
            source.write_text("file payload")
        saved = self.save()
        self.assertTrue(prune.verify_save(saved))
        copy = saved / "payload" / "manifest.json"
        self.assertEqual(
            (copy / "nested").read_text() if is_directory else copy.read_text(),
            "directory payload" if is_directory else "file payload",
        )
        self.assertIsInstance(json.loads((saved / "manifest.json").read_text()), list)

    def test_manifest_named_payload_file(self):
        self.assert_manifest_payload(False)

    def test_manifest_named_payload_directory(self):
        self.assert_manifest_payload(True)

    def test_tamper(self):
        saved = self.save()
        (saved / "payload" / "record").write_text("altered")
        with self.assertRaises(ValueError):
            prune.verify_save(saved)

    def test_failed_copy_preserves_source(self):
        before = (self.root / "record").read_bytes()
        with (
            mock.patch("shit.prune._copy_file", side_effect=OSError("copy failed")),
            self.assertRaisesRegex(OSError, "copy failed"),
        ):
            self.save()
        self.assertEqual((self.root / "record").read_bytes(), before)
        self.assertTrue((self.root / "store.sqlite3").exists())

    def test_in_place_mutation_during_copy_refuses_save(self):
        original = prune.os.fsync
        mutated = False

        def mutate(fd):
            nonlocal mutated
            if not mutated and os.fstat(fd).st_size == 6:
                (self.root / "record").write_bytes(b"change")
                mutated = True
            original(fd)

        with (
            mock.patch.object(prune.os, "fsync", side_effect=mutate),
            self.assertRaisesRegex(ValueError, "source changed during save"),
        ):
            self.save()
        self.assertTrue(mutated)
        self.assertEqual((self.root / "record").read_bytes(), b"change")

    def test_copy_digest_mismatch_refuses_save(self):
        original = prune._copy_file

        def corrupt(source, dest):
            digest = original(source, dest)
            os.pwrite(dest, b"X", 0)
            return digest

        with (
            mock.patch.object(prune, "_copy_file", side_effect=corrupt),
            self.assertRaisesRegex(ValueError, "source changed during save"),
        ):
            self.save()

    def test_loose_state_refused(self):
        self.state.mkdir(mode=0o755)
        self.state.chmod(0o755)
        with self.assertRaises(ValueError):
            self.save()

    def test_missing_state_home_is_created_and_save_verified(self):
        home = self.base / "new" / "state"
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(home)}):
            saved = prune.save_project(prune.plan(self.fd), home / "shit" / "prune")
            self.assertTrue(prune.verify_save(saved))
        for directory in (home.parent, home, home / "shit", home / "shit" / "prune"):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)

    def test_symlink_in_state_home_refused(self):
        (self.base / "home").mkdir(mode=0o700)
        link = self.base / "alias"
        link.symlink_to(self.base, target_is_directory=True)
        with (
            mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(link / "home")}),
            self.assertRaises((OSError, ValueError)),
        ):
            prune.save_project(prune.plan(self.fd), link / "home" / "state")
        self.assertEqual((self.root / "record").read_text(), "record")

    def test_loose_intermediate_state_component_refused(self):
        parent = self.base / "loose"
        parent.mkdir(mode=0o755)
        parent.chmod(0o755)
        with self.assertRaises(ValueError):
            prune.save_project(prune.plan(self.fd), parent / "state")
        self.assertEqual((self.root / "record").read_text(), "record")

    def test_audit_appends(self):
        prune.append_audit(self.state, {"outcome": "saved"})
        prune.append_audit(self.state, {"outcome": "deleted"})
        path = self.state / "prune-audit.log"
        self.assertEqual(
            [json.loads(line)["outcome"] for line in path.read_text().splitlines()],
            ["saved", "deleted"],
        )
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_unique_names(self):
        self.assertNotEqual(self.save(), self.save())

    def test_no_symlinks(self):
        saved = self.save()
        self.assertTrue(all(not p.is_symlink() for p in saved.rglob("*")))
        (self.root / "link").symlink_to("record")
        with self.assertRaises(prune.UnsafeEntry):
            self.save()

    def test_prune_reads_wrap_sqlite_errors(self):
        for operation in (
            prune.store.prune_database_size,
            prune.store.prune_user_version,
            prune.store.prune_has_open_tasks,
        ):
            with (
                self.subTest(operation=operation.__name__),
                mock.patch.object(
                    prune.store.sqlite3,
                    "connect",
                    side_effect=sqlite3.OperationalError("private"),
                ),
            ):
                with self.assertRaises(ShitError) as raised:
                    operation(self.fd)
                self.assertEqual(raised.exception.code, FAILED_CLOSED)
                self.assertNotIn("private", str(raised.exception))

    def test_backup_sqlite_error_fails_closed(self):
        with (
            mock.patch.object(
                prune.store.sqlite3,
                "connect",
                side_effect=sqlite3.OperationalError("private"),
            ),
            self.assertRaises(ShitError) as caught,
        ):
            prune.store.backup_database_fd(self.fd, self.fd, None)
        self.assertEqual(caught.exception.code, FAILED_CLOSED)
        self.assertNotIn("private", str(caught.exception))

    def test_snapshot_cap_checked_before_backup(self):
        with (
            mock.patch(
                "shit.store.prune_database_size", return_value=prune.MAX_FILE_BYTES + 1
            ),
            mock.patch.object(prune.store, "backup_database_fd") as backup,
            self.assertRaisesRegex(ValueError, "snapshot exceeds"),
        ):
            self.save()
        backup.assert_not_called()
        self.assertEqual((self.root / "record").read_text(), "record")

    def test_snapshot_cap_checked_after_backup(self):
        def oversized(_source, destination, _check):
            os.write(destination, b"x" * 9)

        with (
            mock.patch.object(prune, "MAX_FILE_BYTES", 8),
            mock.patch("shit.store.prune_database_size", return_value=8),
            mock.patch.object(
                prune.store, "backup_database_fd", side_effect=oversized
            ) as backup,
            self.assertRaisesRegex(ValueError, "snapshot exceeds save limit"),
        ):
            entries = prune.plan(self.fd)
            entries[:] = [
                prune.Entry(
                    e.path,
                    0 if e.path == "store.sqlite3" else e.size,
                    e.directory,
                    e.device,
                    e.inode,
                )
                for e in entries
            ]
            with mock.patch(
                "shit.prune._open_entry",
                wraps=lambda fd, entry: os.open(entry.path, os.O_RDONLY, dir_fd=fd),
            ):
                prune.save_project(entries, self.state)
        backup.assert_called_once()
        self.assertEqual((self.root / "record").read_text(), "record")

    def test_symlinked_state_component_refused(self):
        target = self.base / "target"
        target.mkdir(mode=0o700)
        link = self.base / "link"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            prune.save_project(prune.plan(self.fd), link / "state")
        self.assertEqual(list(target.iterdir()), [])
        self.assertEqual((self.root / "record").read_text(), "record")

    def test_cap(self):
        with (
            mock.patch.object(prune, "MAX_FILE_BYTES", 2),
            mock.patch("shit.prune._open_entry") as open_entry,
            self.assertRaisesRegex(ValueError, "file exceeds save limit"),
        ):
            self.save()
        open_entry.assert_not_called()

    def test_state_parent_traversal_refused(self):
        with self.assertRaises(ValueError):
            prune._state(self.base / "temporary" / ".." / "target")
        self.assertFalse((self.base / "temporary").exists())
        self.assertFalse((self.base / "target").exists())
        self.assertEqual((self.root / "record").read_text(), "record")

    def test_save_directory_swap_cannot_redirect_copies(self):
        original = prune._open_save_dir
        outside = self.base / "outside"
        outside.mkdir(mode=0o700)

        def swap(state_fd, name):
            fd = original(state_fd, name)
            os.rename(name, name + "-moved", src_dir_fd=state_fd, dst_dir_fd=state_fd)
            os.symlink(outside, name, dir_fd=state_fd)
            return fd

        with (
            mock.patch("shit.prune._open_save_dir", side_effect=swap),
            self.assertRaises((OSError, ValueError)),
        ):
            self.save()
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual((self.root / "record").read_text(), "record")

    def test_state_handle_stays_pinned_after_path_swap(self):
        original = prune._state_fd
        moved = self.state.with_name("moved")

        def swap(path):
            fd = original(path)
            self.state.rename(moved)
            self.state.symlink_to(self.base, target_is_directory=True)
            return fd

        with mock.patch("shit.prune._state_fd", side_effect=swap):
            prune.append_audit(self.state, {"outcome": "saved"})
        self.assertTrue((moved / "prune-audit.log").is_file())
        self.assertFalse((self.base / "prune-audit.log").exists())
