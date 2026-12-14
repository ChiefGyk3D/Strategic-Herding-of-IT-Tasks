"""Command line for enrolled approval keys, and the try-every-available-key rule."""

import datetime as dt
import importlib.util
import io
import os
import tempfile
import unittest
from pathlib import Path

import _bootstrap
from test_key_roster import fingerprint_of, sk_line

from shit import key_roster

spec = importlib.util.spec_from_file_location("approval_keys", _bootstrap.ROOT / "tools" / "approval_keys.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

TODAY = dt.date(2026, 12, 14)


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.dir = self.root / "keys"
        self.dir.mkdir(mode=0o700)
        self.handles = self.root / "handles"
        self.handles.mkdir()
        # A trusted copy of the real helper in a directory with safe modes (the checkout's own
        # directory modes depend on the umask of whoever cloned it).
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.tools.chmod(0o755)
        self.helper = self.tools / "approval_askpass.py"
        self.helper.write_bytes((_bootstrap.ROOT / "tools" / "approval_askpass.py").read_bytes())
        self.helper.chmod(0o755)

    def pub(self, seed, name=None):
        path = self.root / (name or f"k{seed}.pub")
        path.write_text(sk_line(seed) + "\n")
        return str(path)

    def run_tool(self, *args, tty=True, typed="", environ=None, handle_exists=None, helper=None):
        out, err = io.StringIO(), io.StringIO()
        asked = []

        def ask(prompt):
            asked.append(prompt)
            return typed

        code = tool.main(
            list(args), environ if environ is not None else {}, tty, ask, TODAY, out, err,
            handle_exists or (lambda path: os.path.isfile(path)),
            helper=helper or self.helper,
        )
        return code, out.getvalue(), err.getvalue(), asked

    def enroll(self, label, seed, handle=True):
        args = ["add", label, "--pubkey", self.pub(seed), "--dir", str(self.dir)]
        if handle:
            path = self.handles / label
            path.write_text("handle")
            args += ["--handle", str(path)]
        code, out, err, _ = self.run_tool(*args)
        self.assertEqual(code, 0, err)
        return out


class CommandTests(Base):
    def test_add_list_revoke_remove(self):
        out = self.enroll("desk", 1)
        self.assertIn(fingerprint_of(sk_line(1)), out)
        self.enroll("spare", 2)
        code, out, err, _ = self.run_tool("list", "--dir", str(self.dir))
        self.assertEqual((code, err), (0, ""))
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("desk", lines[0])
        self.assertIn("active", lines[0])
        self.assertIn("2026-12-14", lines[0])
        self.assertIn(fingerprint_of(sk_line(1)), lines[0])
        code, out, err, _ = self.run_tool("revoke", "desk", "--dir", str(self.dir))
        self.assertEqual(code, 0, err)
        code, out, _, _ = self.run_tool("list", "--dir", str(self.dir))
        self.assertIn("revoked", out.splitlines()[0])
        self.assertEqual(self.run_tool("remove", "desk", "--dir", str(self.dir))[0], 0)
        self.assertNotIn("desk", self.run_tool("list", "--dir", str(self.dir))[1])

    def test_directory_comes_from_the_environment_when_not_given(self):
        self.enroll("desk", 1)
        code, out, _, _ = self.run_tool("list", environ={tool.DIR_ENV: str(self.dir)})
        self.assertEqual(code, 0)
        self.assertIn("desk", out)

    def test_no_directory_is_a_usage_error_with_no_default(self):
        code, _, err, _ = self.run_tool("list")
        self.assertEqual(code, 2)
        self.assertIn(tool.DIR_ENV, err)

    def test_usage_errors(self):
        for args in (
            [], ["bogus"], ["list", "extra", "--dir", str(self.dir)], ["add", "x", "--dir", str(self.dir)],
            ["revoke", "--dir", str(self.dir)], ["list", "--dir"], ["list", "--dir", str(self.dir), "--unknown"],
            ["add", "x", "--pubkey", "a", "--pubkey", "b", "--dir", str(self.dir)],
            ["remove", "x", "--confirm-lockout", "--dir", str(self.dir)],
        ):
            with self.subTest(args=args):
                self.assertEqual(self.run_tool(*args)[0], 2)

    def test_add_refuses_duplicates_and_unsafe_public_key_files(self):
        self.enroll("desk", 1)
        code, _, err, _ = self.run_tool("add", "desk", "--pubkey", self.pub(2), "--dir", str(self.dir))
        self.assertNotEqual(code, 0)
        self.assertIn("already enrolled", err)
        big = self.root / "big.pub"
        big.write_text("x" * 100000)
        link = self.root / "link.pub"
        link.symlink_to(self.pub(3))
        fifo = self.root / "fifo.pub"
        os.mkfifo(fifo)
        for path in (big, link, fifo, self.root / "missing.pub"):
            with self.subTest(path=path.name):
                code, _, _, _ = self.run_tool("add", "n", "--pubkey", str(path), "--dir", str(self.dir))
                self.assertNotEqual(code, 0)
        self.assertEqual(len(key_roster.load(self.dir).keys), 1)

    def test_lockout_guard_needs_flag_and_typed_phrase(self):
        self.enroll("only", 1)
        code, _out, err, asked = self.run_tool("revoke", "only", "--dir", str(self.dir))
        self.assertEqual(code, 8)
        self.assertIn("last active key", err)
        self.assertEqual(asked, [])
        for typed in ("", "yes", tool.CONFIRM_PHRASE.lower(), tool.CONFIRM_PHRASE + " "):
            with self.subTest(typed=typed):
                code, _, _, asked = self.run_tool("revoke", "only", "--confirm-lockout", "--dir", str(self.dir), typed=typed)
                self.assertEqual(code, 8)
                self.assertEqual(len(asked), 1)
                self.assertEqual(key_roster.load(self.dir).keys[0].state, "active")
        code, _, err, _ = self.run_tool(
            "revoke", "only", "--confirm-lockout", "--dir", str(self.dir), typed=tool.CONFIRM_PHRASE, tty=False
        )
        self.assertEqual(code, 8)
        self.assertEqual(key_roster.load(self.dir).keys[0].state, "active")
        code, _, err, _ = self.run_tool(
            "revoke", "only", "--confirm-lockout", "--dir", str(self.dir), typed=tool.CONFIRM_PHRASE
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(key_roster.load(self.dir).keys[0].state, "revoked")

    def test_confirm_flag_alone_never_revokes_a_non_last_key_differently(self):
        self.enroll("a", 1)
        self.enroll("b", 2)
        code, _, _, asked = self.run_tool("revoke", "a", "--confirm-lockout", "--dir", str(self.dir))
        self.assertEqual(code, 0)
        self.assertEqual(asked, [])

    def test_broken_roster_gives_a_nonzero_exit_and_no_change(self):
        self.enroll("desk", 1)
        roster = self.dir / key_roster.ROSTER_NAME
        roster.write_bytes(b"{")
        code, _, err, _ = self.run_tool("revoke", "desk", "--dir", str(self.dir))
        self.assertEqual(code, 8)
        self.assertEqual(roster.read_bytes(), b"{")
        self.assertNotIn("{", err)


class InvalidEncodingTests(Base):
    def test_invalid_utf8_roster_gives_the_fixed_refusal_and_no_traceback(self):
        roster = self.dir / key_roster.ROSTER_NAME
        for data in (bytes([0xFF]), bytes([0xFF, 0xFE, 0x7B]), b'{"version": 1, "keys": []}' + bytes([0xC3, 0x28])):
            roster.write_bytes(data)
            roster.chmod(0o600)
            for command in ("doctor", "list", "revoke desk", "remove desk"):
                with self.subTest(command=command, data=data[:3]):
                    code, out, err, _ = self.run_tool(*command.split(), "--dir", str(self.dir))
                    self.assertEqual(code, 8)
                    self.assertIn("invalid roster", out + err)
                    self.assertNotIn("Traceback", out + err)
                    self.assertNotIn("codec", out + err)
            self.assertEqual(roster.read_bytes(), data)


class DoctorHelperTests(Base):
    def setUp(self):
        super().setUp()
        self.enroll("a", 1)
        self.enroll("b", 2)

    def doctor(self, helper):
        return self.run_tool("doctor", "--dir", str(self.dir), helper=helper)

    def test_trusted_helper_is_fine(self):
        code, out, err, _ = self.doctor(self.helper)
        self.assertEqual((code, err), (0, ""))
        self.assertNotIn("helper", out)

    def test_missing_malformed_and_unsafe_helpers_are_problems_without_a_traceback(self):
        malformed = self.tools / "bad.py"
        malformed.write_text("def (:\n")
        malformed.chmod(0o755)
        raising = self.tools / "raises.py"
        raising.write_text("raise SystemExit(3)\n")
        raising.chmod(0o755)
        no_function = self.tools / "empty.py"
        no_function.write_text("X = 1\n")
        no_function.chmod(0o755)
        group_writable = self.tools / "gw.py"
        group_writable.write_bytes(self.helper.read_bytes())
        group_writable.chmod(0o775)
        link = self.tools / "link.py"
        link.symlink_to(self.helper)
        fifo = self.tools / "fifo.py"
        os.mkfifo(fifo)
        for helper in (self.tools / "missing.py", malformed, raising, no_function, group_writable, link, fifo, self.tools):
            with self.subTest(helper=helper.name):
                code, out, err, _ = self.doctor(helper)
                self.assertEqual(code, 8)
                self.assertIn("problem: the askpass helper is missing or not a trusted file", out)
                self.assertIn("not ok", out)
                self.assertNotIn("Traceback", out + err)

    def test_an_untrusted_helper_is_never_imported(self):
        marker = self.root / "ran"
        planted = self.tools / "planted.py"
        planted.write_text(f"open({str(marker)!r}, 'w').write('x')\n")
        planted.chmod(0o775)  # group writable: refused before any import
        code, _out, _, _ = self.doctor(planted)
        self.assertEqual(code, 8)
        self.assertFalse(marker.exists())
        self.tools.chmod(0o777)  # a writable directory: also refused before the import
        planted.chmod(0o755)
        code, _out, _, _ = self.doctor(planted)
        self.assertEqual(code, 8)
        self.assertFalse(marker.exists())

    def test_a_helper_that_loads_but_is_not_executable_is_a_problem(self):
        self.helper.chmod(0o644)
        code, out, _, _ = self.doctor(self.helper)
        self.assertEqual(code, 8)
        self.assertIn("problem:", out)


class DoctorTests(Base):
    def test_healthy_warns_on_one_and_fails_on_broken(self):
        code, out, _err, _ = self.run_tool("doctor", "--dir", str(self.dir))
        self.assertEqual(code, 8)
        self.enroll("a", 1)
        code, out, _err, _ = self.run_tool("doctor", "--dir", str(self.dir))
        self.assertEqual(code, 0)
        self.assertIn("warning: only one active key", out)
        self.enroll("b", 2)
        code, out, _, _ = self.run_tool("doctor", "--dir", str(self.dir))
        self.assertEqual(code, 0)
        self.assertNotIn("warning: only one", out)
        (self.handles / "b").unlink()
        code, out, _, _ = self.run_tool("doctor", "--dir", str(self.dir))
        self.assertEqual(code, 8)
        self.assertIn("problem:", out)

    def test_doctor_changes_nothing(self):
        self.enroll("a", 1)
        before = {n: (self.dir / n).read_bytes() for n in os.listdir(self.dir)}
        self.run_tool("doctor", "--dir", str(self.dir))
        self.assertEqual({n: (self.dir / n).read_bytes() for n in os.listdir(self.dir)}, before)


class TryKeysTests(unittest.TestCase):
    def keys(self, *labels):
        return tuple(
            key_roster.Key(label, "SHA256:" + "A" * 43, "x", "/h/" + label, "active", "2026-12-14", "")
            for label in labels
        )

    def test_first_available_key_that_signs_wins_and_later_keys_are_not_asked(self):
        tried = []

        def attempt(key):
            tried.append(key.label)
            return {"a": "unavailable", "b": "signed", "c": "signed"}[key.label]

        winner = tool.try_keys(self.keys("a", "b", "c"), attempt)
        self.assertEqual(winner.label, "b")
        self.assertEqual(tried, ["a", "b"])

    def test_cancel_stops_everything(self):
        tried = []

        def attempt(key):
            tried.append(key.label)
            return "cancelled"

        self.assertIsNone(tool.try_keys(self.keys("a", "b"), attempt))
        self.assertEqual(tried, ["a"])

    def test_nothing_available_or_unknown_result_fails_closed(self):
        self.assertIsNone(tool.try_keys((), lambda key: "signed"))
        self.assertIsNone(tool.try_keys(self.keys("a", "b"), lambda key: "unavailable"))
        tried = []

        def odd(key):
            tried.append(key.label)
            return True

        self.assertIsNone(tool.try_keys(self.keys("a", "b"), odd))
        self.assertEqual(tried, ["a"])

    def test_a_crashing_attempt_counts_as_unavailable(self):
        def attempt(key):
            if key.label == "a":
                raise OSError("device gone")
            return "signed"

        self.assertEqual(tool.try_keys(self.keys("a", "b"), attempt).label, "b")

    def test_user_never_names_a_key_and_revoked_keys_are_never_tried(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "k"
            directory.mkdir(mode=0o700)
            for label, seed in (("a", 1), ("b", 2), ("c", 3)):
                key_roster.add(directory, label, sk_line(seed), today=TODAY, handle="/h/" + label)
            key_roster.revoke(directory, "a", today=TODAY)
            tried = []

            def attempt(key):
                tried.append(key.label)
                return "signed" if key.label == "c" else "unavailable"

            winner = tool.sign_with_any(directory, lambda path: path != "/h/b", attempt)
            self.assertEqual(winner.label, "c")
            self.assertEqual(tried, ["c"])


if __name__ == "__main__":
    unittest.main()
