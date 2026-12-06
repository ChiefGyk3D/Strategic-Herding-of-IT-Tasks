import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _bootstrap  # noqa: F401

from shit import cli_tasks, project, prune, store
from shit.errors import INTERNAL, ShitError


def holder_lock(obj):
    return original_locked(obj, timeout=0)


original_locked = project.Project.locked


class PruneDeletionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix=".proof-235r1", dir=".")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        (self.root / ".git").mkdir()
        (self.root / ".git/HEAD").write_text("ref: refs/heads/main\n")
        (self.root / ".git/objects").mkdir()
        (self.root / ".git/refs").mkdir()
        self.assertEqual(
            cli_tasks.main(["init"], cwd=self.root, stdout=io.StringIO()), 0
        )
        self.state_tmp = tempfile.TemporaryDirectory(prefix=".proof-235r1", dir=".")
        self.addCleanup(self.state_tmp.cleanup)
        self.state = Path(self.state_tmp.name).resolve()
        self.env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.state)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.args = [
            "--yes-prune",
            "--non-interactive",
            "--confirm-name",
            self.root.name,
        ]

    def run_prune(self):
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return prune.main(self.args, cwd=self.root)

    def test_waiting_lock_refuses_detached_or_replaced_store(self):
        flock = project.fcntl.flock
        for create in (False, True):
            for replace in (False, True):
                with self.subTest(create=create, replace=replace):
                    opened = project.Project.open(self.root)
                    store_path = self.root / ".shit"
                    moved = self.root / "detached-store"

                    def detach(
                        fd,
                        operation,
                        store_path=store_path,
                        moved=moved,
                        replace=replace,
                    ):
                        store_path.rename(moved)
                        if replace:
                            store_path.mkdir()
                        return flock(fd, operation)

                    try:
                        with (
                            patch.object(project.fcntl, "flock", side_effect=detach),
                            self.assertRaises(ShitError),
                            opened.locked(create=create),
                        ):
                            self.fail("detached store was locked")
                    finally:
                        opened.close()
                        if replace:
                            store_path.rmdir()
                        moved.rename(store_path)

    def test_post_intent_failure_gets_completion(self):
        with patch.object(
            prune, "delete_project", side_effect=ValueError("source changed since save")
        ):
            self.assertNotEqual(self.run_prune(), 0)
        records = [
            json.loads(line)
            for line in (self.state / "shit/prune/prune-audit.log")
            .read_text()
            .splitlines()
        ]
        self.assertEqual(
            [r["outcome"] for r in records], ["saved", "intent", "deletion-failed"]
        )
        self.assertEqual(records[-1]["reason"], "hash-mismatch")
        self.assertFalse(records[-1]["may_be_partial"])
        self.assertTrue(records[-1]["store_present"])

    def test_deadline_expiring_after_deletion_keeps_success(self):
        self._deadline_after_deletion(audit_failure=False)

    def test_deadline_expiring_after_deletion_keeps_audit_failure(self):
        self._deadline_after_deletion(audit_failure=True)

    def _deadline_after_deletion(self, audit_failure):
        delete = prune.delete_project
        check = project.Project.check_deadline
        append = prune.append_audit
        completed = False

        def delete_then_expire(*args, **kwargs):
            nonlocal completed
            result = delete(*args, **kwargs)
            completed = True
            return result

        def deadline(proj):
            if completed:
                raise TimeoutError("deadline expired")
            return check(proj)

        def audit(state, record):
            if audit_failure and record["outcome"] == "deleted":
                raise OSError("completion audit failed")
            return append(state, record)

        with (
            patch.object(prune, "delete_project", side_effect=delete_then_expire),
            patch.object(project.Project, "check_deadline", deadline),
            patch.object(prune, "append_audit", side_effect=audit),
        ):
            result = self.run_prune()
        records = [
            json.loads(line)
            for line in (self.state / "shit/prune/prune-audit.log")
            .read_text()
            .splitlines()
        ]
        self.assertEqual(result == 0, not audit_failure)
        self.assertEqual(
            records[-1]["outcome"],
            "deleted-audit-failed" if audit_failure else "deleted",
        )
        self.assertFalse((self.root / ".shit").exists())

    def test_deleted_audit_failure_attempts_completion(self):
        original = prune.append_audit

        def fail_deleted(state, record):
            if record["outcome"] == "deleted":
                raise OSError("completion audit failed")
            original(state, record)

        stderr = io.StringIO()
        with (
            patch.object(prune, "append_audit", side_effect=fail_deleted),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertNotEqual(prune.main(self.args, cwd=self.root), 0)
        records = [
            json.loads(line)
            for line in (self.state / "shit/prune/prune-audit.log")
            .read_text()
            .splitlines()
        ]
        self.assertEqual(records[-1]["outcome"], "deleted-audit-failed")
        self.assertTrue(records[-1]["store_removed"])
        self.assertFalse((self.root / ".shit").exists())
        self.assertIn("completion audit failed", stderr.getvalue())
        self.assertIn("deletion completed", stderr.getvalue())
        self.assertIn("audit incomplete", stderr.getvalue())
        self.assertIn(records[-1]["save_id"], stderr.getvalue())

    def test_deleted_audit_fallback_failure_reports_state(self):
        original = prune.append_audit
        attempts = []

        def fail_completion(state, record):
            attempts.append(record["outcome"])
            if record["outcome"] in ("deleted", "deleted-audit-failed"):
                raise OSError("completion audit failed")
            original(state, record)

        stderr = io.StringIO()
        with (
            patch.object(prune, "append_audit", side_effect=fail_completion),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertNotEqual(prune.main(self.args, cwd=self.root), 0)
        self.assertEqual(attempts[-2:], ["deleted", "deleted-audit-failed"])
        self.assertFalse((self.root / ".shit").exists())
        self.assertIn("saved copy:", stderr.getvalue())
        self.assertIn("deletion completed", stderr.getvalue())
        self.assertIn("audit incomplete", stderr.getvalue())

    def test_store_connect_refuses_prune_marker(self):
        marker = self.root / ".shit/.prune-in-progress"
        marker.write_text("123 2026-01-01T00:00:00Z\n")
        root, identity = project.discover_root_identity(self.root)
        opened = project.Project.open(root, identity)
        try:
            with self.assertRaises(ShitError) as refusal:
                conn = store.connect(opened)
                conn.close()
            self.assertIn(str(marker), refusal.exception.message)
        finally:
            opened.close()

    def test_marker_classification_and_clear(self):
        marker = self.root / ".shit/.prune-in-progress"
        root, identity = project.discover_root_identity(self.root)
        opened = project.Project.open(root, identity)
        self.addCleanup(opened.close)
        valid = json.dumps({"pid": 123, "start_utc": "2026-01-01T00:00:00Z"})
        for kind in ("stale", "garbage", "symlink", "directory", "foreign"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    marker.symlink_to("missing")
                elif kind == "directory":
                    marker.mkdir()
                else:
                    marker.write_text(valid if kind != "garbage" else "bad")
                owner_patch = (
                    patch("shit.project.os.getuid", return_value=-1)
                    if kind == "foreign"
                    else contextlib.nullcontext()
                )
                with owner_patch:
                    with self.assertRaises(ShitError) as refusal:
                        store.connect(opened)
                    self.assertIn(str(marker), refusal.exception.message)
                    self.assertIn(
                        "stale" if kind == "stale" else "unknown",
                        refusal.exception.message,
                    )
                    self.assertIn(
                        "shit prune --clear-marker", refusal.exception.message
                    )
                    with (
                        contextlib.redirect_stdout(io.StringIO()),
                        contextlib.redirect_stderr(io.StringIO()),
                    ):
                        result = prune.main(
                            ["--clear-marker", "--yes-clear"], cwd=self.root
                        )
                    self.assertEqual(result == 0, kind == "stale")
                if marker.is_dir():
                    marker.rmdir()
                elif marker.is_symlink() or marker.exists():
                    marker.unlink()
        marker.write_text(valid)
        with opened.locked():
            with self.assertRaises(ShitError) as refusal:
                store.connect(opened)
            self.assertIn("active", refusal.exception.message)
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertNotEqual(prune.main(["--clear-marker"], cwd=self.root), 0)
            self.assertTrue(marker.exists())

    def test_open_connection_and_project_mutations_refuse_marker(self):
        root, identity = project.discover_root_identity(self.root)
        opened = project.Project.open(root, identity)
        self.addCleanup(opened.close)
        conn = store.connect(opened)
        self.addCleanup(conn.close)
        (self.root / ".shit/.prune-in-progress").write_text("in progress\n")
        operations = {
            "transaction": lambda: store.write_transaction(conn).__enter__(),
            "migration_begin": lambda: store.migration_begin(conn),
            "init_store": lambda: store.init_store(opened),
            "project_init": lambda: project.Project.init(root, identity),
            "create_lock": lambda: opened.locked(create=True).__enter__(),
            "write_atomic": lambda: opened.write_atomic("tasks/a", b"a"),
            "append": lambda: opened.append("tasks/a", b"a"),
            "ensure_dir": lambda: opened.ensure_dir("new"),
            "create_exclusive": lambda: opened.create_exclusive("tasks/a", b"a"),
            "finish_publications": lambda: opened.finish_publications("tasks"),
            "remove": lambda: opened.remove("tasks/a"),
        }
        for name, operation in operations.items():
            with self.subTest(name=name), self.assertRaises(ShitError):
                operation()

    def test_transaction_started_before_marker_rolls_back_at_commit(self):
        root, identity = project.discover_root_identity(self.root)
        opened = project.Project.open(root, identity)
        self.addCleanup(opened.close)
        conn = store.connect(opened)
        self.addCleanup(conn.close)
        original = conn.execute("PRAGMA user_version").fetchone()[0]
        with self.assertRaises(ShitError), store.write_transaction(conn):
            conn.execute(f"PRAGMA user_version = {original + 1}")
            (self.root / ".shit/.prune-in-progress").write_text("in progress\n")
        self.assertFalse(conn.in_transaction)
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], original)

    def test_migration_started_before_marker_rolls_back_at_commit(self):
        conn = store.connect_for_migration(self.root / ".shit/store.sqlite3")
        self.addCleanup(conn.close)
        original = conn.execute("PRAGMA user_version").fetchone()[0]
        store.migration_begin(conn)
        conn.execute(f"PRAGMA user_version = {original + 1}")
        (self.root / ".shit/.prune-in-progress").write_text("in progress\n")
        with self.assertRaises(ShitError):
            store.migration_commit(conn)
        self.assertFalse(conn.in_transaction)
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], original)

    def test_migration_open_refuses_prune_marker_and_internal_bypass(self):
        marker = self.root / ".shit/.prune-in-progress"
        marker.write_text("in progress\n")
        database = self.root / ".shit/store.sqlite3"
        with self.assertRaises(ShitError) as refusal:
            store.connect_for_migration(database)
        self.assertIn(str(marker), refusal.exception.message)
        conn = store.connect_for_migration(database, _allow_prune_marker=True)
        conn.close()

    def test_changed_sqlite_counter_after_verification_stops_unlink(self):
        original = prune._digest
        original_delete = prune.delete_project
        changed = False
        deleting = False

        def digest(fd, *args):
            nonlocal changed
            result = original(fd, *args)
            if (
                deleting
                and not changed
                and os.readlink(f"/proc/self/fd/{fd}")
                == str(self.root / ".shit/store.sqlite3")
            ):
                changed = True
                with (self.root / ".shit/store.sqlite3").open("r+b") as stream:
                    stream.seek(24)
                    counter = int.from_bytes(stream.read(4), "big")
                    stream.seek(24)
                    stream.write(((counter + 1) % (1 << 32)).to_bytes(4, "big"))
            return result

        def delete(*args, **kwargs):
            nonlocal deleting
            deleting = True
            return original_delete(*args, **kwargs)

        with (
            patch.object(prune, "_digest", side_effect=digest),
            patch.object(prune, "delete_project", side_effect=delete),
        ):
            self.assertNotEqual(self.run_prune(), 0)
        self.assertTrue(changed)
        self.assertTrue((self.root / ".shit/store.sqlite3").exists())

    def test_lock_contention_refuses_without_changes(self):
        root, identity = project.discover_root_identity(self.root)
        holder = project.Project.open(root, identity)
        before = (self.root / ".shit/store.sqlite3").read_bytes()
        try:
            with (
                holder.locked(),
                patch.object(
                    project.Project,
                    "locked",
                    autospec=True,
                    side_effect=lambda obj, **kw: holder_lock(obj),
                ),
            ):
                self.assertNotEqual(self.run_prune(), 0)
        finally:
            holder.close()
        self.assertEqual((self.root / ".shit/store.sqlite3").read_bytes(), before)
        self.assertFalse((self.state / "shit").exists())

    def test_open_tasks_and_writer_are_locked(self):
        original = prune._has_open_tasks

        def check(entries):
            root, identity = project.discover_root_identity(self.root)
            writer = project.Project.open(root, identity)
            try:
                with self.assertRaises(ShitError), writer.locked(timeout=0):
                    pass
            finally:
                writer.close()
            return original(entries)

        with patch.object(prune, "_has_open_tasks", side_effect=check):
            self.assertEqual(self.run_prune(), 0)

    def test_prune_marker_blocks_other_process_writer_at_each_stage(self):
        script = """
import sys
from shit import project, store
from shit.errors import ShitError
root, identity = project.discover_root_identity(sys.argv[1])
opened = project.Project.open(root, identity)
try:
    try:
        conn = store.connect(opened)
        conn.execute("CREATE TABLE prune_writer_proof (value TEXT)")
        conn.execute("INSERT INTO prune_writer_proof VALUES ('written')")
        conn.close()
    except ShitError as exc:
        sys.exit(0 if 'prune in progress' in exc.message else 2)
    sys.exit(1)
finally:
    opened.close()
"""
        stages = []
        marker = self.root / ".shit/.prune-in-progress"

        def probe(stage):
            self.assertTrue(marker.is_file(), stage)
            stages.append(stage)
            result = subprocess.run(
                [sys.executable, "-c", script, str(self.root)],
                cwd=Path(__file__).resolve().parent.parent,
                capture_output=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode())

        plan, check, save, delete = (
            prune.plan,
            prune._has_open_tasks,
            prune.save_project,
            prune.delete_project,
        )

        def inventory(*args, **kwargs):
            probe("inventory")
            return plan(*args, **kwargs)

        def tasks(*args, **kwargs):
            probe("tasks")
            return check(*args, **kwargs)

        def saving(*args, **kwargs):
            probe("save")
            return save(*args, **kwargs)

        def deleting(*args, **kwargs):
            probe("deletion")
            return delete(*args, **kwargs)

        with (
            patch.object(prune, "plan", side_effect=inventory),
            patch.object(prune, "_has_open_tasks", side_effect=tasks),
            patch.object(prune, "save_project", side_effect=saving),
            patch.object(prune, "delete_project", side_effect=deleting),
        ):
            self.assertEqual(self.run_prune(), 0)
        self.assertEqual(stages, ["inventory", "tasks", "save", "deletion"])
        self.assertFalse(marker.exists())

    def test_marker_removed_after_refusal(self):
        marker = self.root / ".shit/.prune-in-progress"
        with patch.object(prune, "_has_open_tasks", return_value=True):
            self.assertNotEqual(self.run_prune(), 0)
        self.assertFalse(marker.exists())

    def test_deadline_mid_deletion_reports_partial(self):
        (self.root / ".shit/zz_one").write_text("one")
        (self.root / ".shit/zz_two").write_text("two")
        original = os.unlink
        removed = []

        def unlink(path, *, dir_fd=None):
            original(path, dir_fd=dir_fd)
            removed.append(path)

        original_check = project.Project.check_deadline

        def deadline(obj):
            if removed:
                raise ShitError(INTERNAL)
            return original_check(obj)

        err = io.StringIO()
        with (
            patch.object(prune.os, "unlink", side_effect=unlink),
            patch.object(project.Project, "check_deadline", deadline),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(err),
        ):
            self.assertNotEqual(prune.main(self.args, cwd=self.root), 0)
        self.assertTrue(removed)
        self.assertTrue((self.root / ".shit").exists())
        self.assertIn("deletion may be partial", err.getvalue())

    def assert_partial_marker(self, failure):
        (self.root / ".shit/zz_one").write_text("one")
        (self.root / ".shit/zz_two").write_text("two")
        original = os.unlink
        removed = []
        digest = prune._digest
        check = project.Project.check_deadline

        def unlink(path, *, dir_fd=None):
            original(path, dir_fd=dir_fd)
            removed.append(path)
            if failure == "exception":
                raise OSError("injected failure")

        def deadline(obj):
            if removed and failure == "deadline":
                raise ShitError(INTERNAL)
            return check(obj)

        def changed_digest(*args, **kwargs):
            result = digest(*args, **kwargs)
            if removed and failure == "hash":
                return (-1, "changed")
            return result

        err = io.StringIO()
        with (
            patch.object(prune.os, "unlink", side_effect=unlink),
            patch.object(project.Project, "check_deadline", deadline),
            patch.object(prune, "_digest", side_effect=changed_digest),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(err),
        ):
            self.assertNotEqual(prune.main(self.args, cwd=self.root), 0)
        self.assertTrue(removed)
        marker = self.root / ".shit/.prune-in-progress"
        self.assertTrue(marker.exists())
        self.assertEqual(json.loads(marker.read_text())["outcome"], "partial")
        self.assertIn("shit prune --clear-marker", err.getvalue())
        self.assertIn("saved copy:", err.getvalue())
        root, identity = project.discover_root_identity(self.root)
        opened = project.Project.open(root, identity)
        try:
            with self.assertRaises(ShitError):
                store.connect(opened)
        finally:
            opened.close()

    def test_partial_marker_recovery_requires_confirmation(self):
        self.assert_partial_marker("deadline")
        marker = self.root / ".shit/.prune-in-progress"
        body = json.loads(marker.read_text())
        root, identity = project.discover_root_identity(self.root)
        opened = project.Project.open(root, identity)
        try:
            self.assertEqual(project.prune_marker_status(opened._fd)[0], "stale")
        finally:
            opened.close()
        saved = self.state / "shit/prune" / body["save_id"]
        for args, expected in (
            (["--clear-marker"], False),
            (["--clear-marker", "--yes-clear"], True),
        ):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                result = prune.main(args, cwd=self.root)
            self.assertEqual(result == 0, expected)
            self.assertIn(str(saved), out.getvalue() + err.getvalue())
            self.assertEqual(marker.exists(), not expected)

    def test_recovery_refuses_missing_or_corrupt_saved_copy(self):
        self.assert_partial_marker("deadline")
        marker = self.root / ".shit/.prune-in-progress"
        body = json.loads(marker.read_text())
        saved = self.state / "shit/prune" / body["save_id"]
        with (
            tempfile.TemporaryDirectory(prefix=".proof-235r1", dir=".") as other,
            patch.dict(os.environ, {"XDG_STATE_HOME": str(Path(other).resolve())}),
        ):
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertNotEqual(
                    prune.main(["--clear-marker", "--yes-clear"], cwd=self.root), 0
                )
            self.assertTrue(marker.exists())
        manifest = json.loads((saved / "manifest.json").read_text())
        payload = saved / "payload" / bytes.fromhex(manifest[0]["path_hex"]).decode()
        payload.write_bytes(b"corrupted")
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertNotEqual(
                prune.main(["--clear-marker", "--yes-clear"], cwd=self.root), 0
            )
        self.assertTrue(marker.exists())

    def test_partial_marker_unknown_shapes_refused(self):
        marker = self.root / ".shit/.prune-in-progress"
        base = {
            "pid": 123,
            "start_utc": "2026-01-01T00:00:00Z",
            "save_id": "save",
            "outcome": "partial",
        }
        variants = [
            {**base, "outcome": "deleted"},
            {**base, "extra": 1},
            {**base, "save_id": "../escape"},
            {k: v for k, v in base.items() if k != "save_id"},
        ]
        for body in variants:
            with self.subTest(body=body):
                marker.write_text(json.dumps(body))
                with (
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertNotEqual(
                        prune.main(["--clear-marker", "--yes-clear"], cwd=self.root), 0
                    )
                self.assertTrue(marker.exists())

    def test_partial_marker_after_deadline(self):
        self.assert_partial_marker("deadline")

    def test_partial_marker_after_hash_mismatch(self):
        self.assert_partial_marker("hash")

    def test_partial_marker_after_exception(self):
        self.assert_partial_marker("exception")

    def test_deletion_directory_listings_are_linear(self):
        for i in range(40):
            (self.root / ".shit" / f"item{i}").write_text("x")
        original = project.bounded_names
        calls = []

        def listing(fd):
            calls.append(fd)
            return original(fd)

        with patch.object(project, "bounded_names", side_effect=listing):
            self.assertEqual(self.run_prune(), 0)
        self.assertLessEqual(len(calls), 8)

    def test_unexpected_child_during_deletion_is_reported(self):
        (self.root / ".shit/zz_first").write_text("x")
        original = os.unlink
        injected = False

        def unlink(path, *, dir_fd=None):
            nonlocal injected
            original(path, dir_fd=dir_fd)
            if not injected:
                (self.root / ".shit/intruder").write_text("foreign")
                injected = True

        err = io.StringIO()
        with (
            patch.object(prune.os, "unlink", side_effect=unlink),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(err),
        ):
            self.assertNotEqual(prune.main(self.args, cwd=self.root), 0)
        self.assertTrue((self.root / ".shit/intruder").exists())
        self.assertIn("unexpected", err.getvalue())
        records = [
            json.loads(line)
            for line in (self.state / "shit/prune/prune-audit.log")
            .read_text()
            .splitlines()
        ]
        self.assertEqual(records[-1]["outcome"], "deletion-failed")
        self.assertEqual(records[-1]["list_size"], 1)
        self.assertEqual(
            records[-1]["first_unexpected_entry"], prune._escape("intruder")
        )

    def test_deletion_operation_budget_stops_honestly(self):
        (self.root / ".shit/zz_first").write_text("x")
        err = io.StringIO()
        with (
            patch.object(prune, "MAX_DELETE_OPERATIONS", 1, create=True),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(err),
        ):
            self.assertNotEqual(prune.main(self.args, cwd=self.root), 0)
        self.assertTrue((self.root / ".shit").exists())
        self.assertIn("deletion may be partial", err.getvalue())

    def test_mountinfo_parser_and_refusal(self):
        root = str(self.root)
        store = root + "/.shit"
        base = "1 0 0:1 / / rw - rootfs rootfs rw\n"
        prune._check_mountinfo(base, root, store)
        for mount in (store, store + r"/space\040and\134slash"):
            with self.subTest(mount=mount):
                text = base + f"2 1 0:1 / {mount} rw - ext4 /dev/test rw\n"
                with self.assertRaises(ValueError):
                    prune._check_mountinfo(text, root, store)
        with self.assertRaises(ValueError):
            prune._check_mountinfo("invalid\n", root, store)
        with (
            patch.object(prune, "MOUNTINFO_PATH", "/nonexistent/mountinfo"),
            self.assertRaises(OSError),
        ):
            prune._check_mounts(root, store)

    def test_dry_run_refuses_nested_mount_or_unavailable_mountinfo(self):
        mountinfo = self.root / "mountinfo"
        base = "1 0 0:1 / / rw - rootfs rootfs rw\n"
        nested = f"2 1 0:1 / {self.root}/.shit/nested rw - ext4 /dev/test rw\n"
        for contents in (base + nested, "invalid\n", None):
            with self.subTest(contents=contents):
                if contents is not None:
                    mountinfo.write_text(contents)
                path = mountinfo if contents is not None else self.root / "missing"
                with (
                    patch.object(prune, "MOUNTINFO_PATH", str(path)),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertNotEqual(prune.main([], cwd=self.root), 0)
                self.assertTrue((self.root / ".shit").is_dir())

    def test_real_bind_mount_refuses(self):
        try:
            probe = subprocess.run(
                ["unshare", "-Urm", "true"], capture_output=True, timeout=5, check=False
            )
            available = probe.returncode == 0 and not os.environ.get(
                "SHIT_TEST_DISABLE_NAMESPACES"
            )
        except (OSError, subprocess.TimeoutExpired):
            available = False
        if not available:
            self.skipTest("user and mount namespaces are not available here")
        external = self.root / "external"
        external.mkdir()
        (external / "victim").write_text("keep")
        (self.root / ".shit/mounted").mkdir()
        script = """
import subprocess, sys
from shit import prune
root = sys.argv[1]
result = subprocess.run(['mount', '--bind', root + '/external', root + '/.shit/mounted'], capture_output=True)
if result.returncode:
    sys.exit(77)
result = prune.main(['--yes-prune', '--non-interactive', '--confirm-name', root.rsplit('/', 1)[-1]], cwd=root)
sys.exit(0 if result != 0 else 1)
"""
        try:
            result = subprocess.run(
                ["unshare", "-Urm", sys.executable, "-c", script, str(self.root)],
                cwd=Path(__file__).resolve().parent.parent,
                capture_output=True,
                check=False,
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.skipTest(f"mount namespace unavailable: {exc}")
        if result.returncode in (1, 77) and (
            b"unshare failed" in result.stderr or result.returncode == 77
        ):
            self.skipTest("user/mount namespace or bind mount unavailable")
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual((external / "victim").read_text(), "keep")

    def test_namespace_probe_failure_skips_bind_mount(self):
        with (
            patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1)),
            self.assertRaisesRegex(
                unittest.SkipTest, "user and mount namespaces are not available here"
            ),
        ):
            self.test_real_bind_mount_refuses()

    def test_mount_appearing_before_deletion_refuses(self):
        original = prune.append_audit

        def inject(state, record):
            original(state, record)
            if record["outcome"] == "saved":
                mount_guard.side_effect = ValueError("mount appeared")

        with (
            patch.object(prune, "_check_mounts", create=True) as mount_guard,
            patch.object(prune, "append_audit", side_effect=inject),
        ):
            self.assertNotEqual(self.run_prune(), 0)
        self.assertTrue((self.root / ".shit/store.sqlite3").exists())

    def test_intent_identifies_save_and_failed_intent_preserves_store(self):
        original = prune.append_audit

        def fail_intent(state, record):
            if record["outcome"] == "intent":
                raise OSError("intent failed")
            original(state, record)

        with patch.object(prune, "append_audit", side_effect=fail_intent):
            self.assertNotEqual(self.run_prune(), 0)
        self.assertTrue((self.root / ".shit/store.sqlite3").exists())

    def test_intent_record_identifies_saved_manifest(self):
        import hashlib

        self.assertEqual(self.run_prune(), 0)
        state = self.state / "shit/prune"
        records = [
            json.loads(line)
            for line in (state / "prune-audit.log").read_text().splitlines()
        ]
        intent = next(r for r in records if r["outcome"] == "intent")
        saved = next(p for p in state.iterdir() if p.is_dir())
        self.assertEqual(intent["save_id"], saved.name)
        self.assertEqual(intent["save_display"], prune._escape(saved.name))
        self.assertTrue((state / intent["save_id"] / "payload").is_dir())
        self.assertEqual(
            intent["manifest_sha256"],
            hashlib.sha256((saved / "manifest.json").read_bytes()).hexdigest(),
        )

    def test_success_saves_and_audits_before_and_after_deletion(self):
        (self.root / ".shit/extra").write_text("data")
        self.assertEqual(self.run_prune(), 0)
        self.assertFalse((self.root / ".shit").exists())
        state = self.state / "shit/prune"
        records = [
            json.loads(line)
            for line in (state / "prune-audit.log").read_text().splitlines()
        ]
        self.assertEqual(
            [r["outcome"] for r in records], ["saved", "intent", "deleted"]
        )
        saved = next(p for p in state.iterdir() if p.is_dir())
        self.assertEqual((saved / "payload" / "extra").read_text(), "data")

    def test_deletion_sync_order_before_completion(self):
        nested = self.root / ".shit/nested"
        nested.mkdir()
        (nested / "item").write_text("data")
        events = []
        sync, unlink, rmdir, audit = os.fsync, os.unlink, os.rmdir, prune.append_audit

        def fd_path(fd):
            return Path(os.readlink(f"/proc/self/fd/{fd}"))

        def record_sync(fd):
            events.append(("sync", fd_path(fd)))
            return sync(fd)

        def record_unlink(path, *, dir_fd=None):
            events.append(("unlink", fd_path(dir_fd) / path))
            return unlink(path, dir_fd=dir_fd)

        def record_rmdir(path, *, dir_fd=None):
            events.append(("rmdir", fd_path(dir_fd) / path))
            return rmdir(path, dir_fd=dir_fd)

        def record_audit(state, record):
            events.append(("audit", record["outcome"]))
            return audit(state, record)

        with (
            patch.object(prune.os, "fsync", side_effect=record_sync),
            patch.object(prune.os, "unlink", side_effect=record_unlink),
            patch.object(prune.os, "rmdir", side_effect=record_rmdir),
            patch.object(prune, "append_audit", side_effect=record_audit),
        ):
            self.assertEqual(self.run_prune(), 0)
        for directory in (nested, self.root / ".shit"):
            removed = events.index(("rmdir", directory))
            children = [
                i
                for i, (kind, path) in enumerate(events)
                if kind in ("unlink", "rmdir") and path.parent == directory
            ]
            self.assertTrue(children)
            self.assertTrue(
                any(
                    max(children) < i < removed
                    for i, event in enumerate(events)
                    if event == ("sync", directory)
                )
            )
        self.assertLess(
            events.index(("rmdir", self.root / ".shit")),
            events.index(("sync", self.root)),
        )
        self.assertLess(
            events.index(("sync", self.root)), events.index(("audit", "deleted"))
        )

    def test_nested_deletion_sync_failure_records_remaining_store(self):
        nested = self.root / ".shit/nested\nname"
        nested.mkdir()
        (nested / "item").write_text("data")
        real_sync = os.fsync

        def sync(fd):
            if Path(os.readlink(f"/proc/self/fd/{fd}")) == nested:
                raise OSError("directory sync failed")
            return real_sync(fd)

        with patch.object(prune.os, "fsync", side_effect=sync):
            self.assertNotEqual(self.run_prune(), 0)
        records = [
            json.loads(line)
            for line in (self.state / "shit/prune/prune-audit.log")
            .read_text()
            .splitlines()
        ]
        self.assertEqual(records[-1]["outcome"], "deletion-failed")
        self.assertFalse(records[-1]["store_root_removed"])
        self.assertEqual(records[-1]["failed_directory"], prune._escape("nested\nname"))
        self.assertTrue((self.root / ".shit").exists())

    def test_final_project_root_sync_failure_records_removed(self):
        real_sync = os.fsync

        def sync(fd):
            if Path(os.readlink(f"/proc/self/fd/{fd}")) == self.root:
                raise OSError("directory sync failed")
            return real_sync(fd)

        with patch.object(prune.os, "fsync", side_effect=sync):
            self.assertNotEqual(self.run_prune(), 0)
        records = [
            json.loads(line)
            for line in (self.state / "shit/prune/prune-audit.log")
            .read_text()
            .splitlines()
        ]
        self.assertEqual(records[-1]["outcome"], "deletion-failed")
        self.assertTrue(records[-1]["store_root_removed"])
        self.assertEqual(records[-1]["failed_directory"], "<project root>")
        self.assertFalse((self.root / ".shit").exists())

    def test_saved_path_and_errors_escape_control_characters(self):
        odd_state = self.state / "state\n\x1bname"
        odd_state.mkdir(mode=0o700)
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.dict(os.environ, {"XDG_STATE_HOME": str(odd_state)}),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertEqual(prune.main(self.args, cwd=self.root), 0)
        self.assertIn("state\\n\\u001bname", stdout.getvalue())
        self.assertNotIn("state\n\x1bname", stdout.getvalue() + stderr.getvalue())

    def test_failure_escapes_exception_and_saved_path(self):
        odd_state = self.state / "state\n\x1bname"
        odd_state.mkdir(mode=0o700)
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.dict(os.environ, {"XDG_STATE_HOME": str(odd_state)}),
            patch.object(
                prune, "delete_project", side_effect=OSError("bad\n\x1bmessage")
            ),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertNotEqual(prune.main(self.args, cwd=self.root), 0)
        output = stdout.getvalue() + stderr.getvalue()
        self.assertIn("bad\\n\\u001bmessage", output)
        self.assertIn("state\\n\\u001bname", output)
        self.assertNotIn("\x1b", output)
        self.assertNotIn("bad\n", output)

    def test_state_directory_syncs_after_save_and_each_audit(self):
        events = []
        real_fsync = os.fsync
        real_unlink = os.unlink
        state = self.state / "shit/prune"

        def sync(fd):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            events.append(("sync", path))
            return real_fsync(fd)

        def unlink(path, *, dir_fd=None):
            events.append(("unlink", None))
            return real_unlink(path, dir_fd=dir_fd)

        with (
            patch.object(prune.os, "fsync", side_effect=sync),
            patch.object(prune.os, "unlink", side_effect=unlink),
        ):
            self.assertEqual(self.run_prune(), 0)

        first_unlink = events.index(("unlink", None))
        audit = state / "prune-audit.log"
        audit_syncs = [i for i, event in enumerate(events) if event == ("sync", audit)]
        state_syncs = [i for i, event in enumerate(events) if event == ("sync", state)]
        manifest_sync = next(
            i
            for i, (kind, path) in enumerate(events)
            if kind == "sync" and path.name == "manifest.json"
        )
        self.assertEqual(len(audit_syncs), 3)
        self.assertTrue(any(manifest_sync < i < audit_syncs[0] for i in state_syncs))
        self.assertTrue(any(audit_syncs[0] < i < first_unlink for i in state_syncs))
        self.assertTrue(any(audit_syncs[2] < i for i in state_syncs))

    def test_saved_payload_changes_before_deletion_refuse(self):
        victim = self.root / ".shit/zz_payload"
        victim.write_text("saved bytes")
        original = prune.append_audit

        for change in ("rename", "remove", "alter"):
            with self.subTest(change=change):

                def mutate(state, record, change=change):
                    original(state, record)
                    if record["outcome"] == "saved":
                        saved = next(
                            p
                            for p in Path(state).iterdir()
                            if p.is_dir() and (p / "payload/zz_payload").exists()
                        )
                        payload = saved / "payload/zz_payload"
                        if change == "rename":
                            payload.rename(payload.with_name("renamed"))
                        elif change == "remove":
                            payload.rename(self.root / "removed-payload")
                        else:
                            payload.write_text("changed bytes")

                with patch.object(prune, "append_audit", side_effect=mutate):
                    self.assertNotEqual(self.run_prune(), 0)
                self.assertEqual(victim.read_text(), "saved bytes")
                self.assertTrue((self.root / ".shit/store.sqlite3").exists())

    def test_unexpected_entry_stops_deletion(self):
        original = prune.append_audit

        def inject(state, record):
            original(state, record)
            if record["outcome"] == "saved":
                (self.root / ".shit/unexpected").write_text("keep")

        with patch.object(prune, "append_audit", side_effect=inject):
            self.assertNotEqual(self.run_prune(), 0)
        self.assertEqual((self.root / ".shit/unexpected").read_text(), "keep")
        self.assertTrue((self.root / ".shit/store.sqlite3").exists())

    def test_in_place_mutation_after_save_stops_deletion(self):
        victim = self.root / ".shit/zz_victim"
        victim.write_bytes(b"before")
        original = prune.append_audit

        def mutate(state, record):
            original(state, record)
            if record["outcome"] == "saved":
                victim.write_bytes(b"after!")

        with patch.object(prune, "append_audit", side_effect=mutate):
            self.assertNotEqual(self.run_prune(), 0)
        self.assertEqual(victim.read_bytes(), b"after!")
        self.assertTrue((self.root / ".shit/store.sqlite3").exists())

    def test_moved_ancestors_stop_before_unlink(self):
        for ancestor in ("project", "store", "outer", "inner"):
            with self.subTest(ancestor=ancestor):
                nested = self.root / ".shit/zz_outer/inner"
                nested.mkdir(parents=True, exist_ok=True)
                (self.root / ".shit/zz_outer").chmod(0o700)
                nested.chmod(0o700)
                (nested / "victim").write_text("keep")
                source = {
                    "project": self.root,
                    "store": self.root / ".shit",
                    "outer": self.root / ".shit/zz_outer",
                    "inner": nested,
                }[ancestor]
                destination = self.root.parent / (self.root.name + "-moved")
                original = prune._open_entry
                moved = False

                def move_after_open(
                    fd,
                    path,
                    *,
                    original=original,
                    source=source,
                    destination=destination,
                ):
                    nonlocal moved
                    result = original(fd, path)
                    if path.path == "zz_outer/inner/victim":
                        source.rename(destination)
                        moved = True
                    return result

                try:
                    with patch.object(
                        prune, "_open_entry", side_effect=move_after_open
                    ):
                        self.assertNotEqual(self.run_prune(), 0)
                    self.assertTrue(moved)
                    relative = {
                        "project": ".shit/zz_outer/inner/victim",
                        "store": "zz_outer/inner/victim",
                        "outer": "inner/victim",
                        "inner": "victim",
                    }[ancestor]
                    self.assertEqual((destination / relative).read_text(), "keep")
                finally:
                    if moved:
                        destination.rename(source)

    def test_missing_proc_descriptor_paths_refuses_deletion(self):
        with patch.object(prune.os, "readlink", side_effect=OSError("no proc")):
            self.assertNotEqual(self.run_prune(), 0)
        self.assertTrue((self.root / ".shit/store.sqlite3").exists())

    def test_predelete_failures_leave_store_untouched(self):
        for target in ("save_project", "verify_save", "append_audit"):
            with self.subTest(target=target):
                before = {
                    p: p.read_bytes()
                    for p in (self.root / ".shit").rglob("*")
                    if p.is_file()
                }
                with patch.object(prune, target, side_effect=OSError("injected")):
                    self.assertNotEqual(self.run_prune(), 0)
                self.assertEqual(
                    {
                        p: p.read_bytes()
                        for p in (self.root / ".shit").rglob("*")
                        if p.is_file()
                    },
                    before,
                )
