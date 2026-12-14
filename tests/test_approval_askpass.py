"""Askpass prompt helper: backend choice per platform, fail closed, hostile dialog text, real runner."""

import importlib.util
import io
import os
import pty
import select
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap

spec = importlib.util.spec_from_file_location(
    "approval_askpass", _bootstrap.ROOT / "tools" / "approval_askpass.py"
)
askpass = importlib.util.module_from_spec(spec)
spec.loader.exec_module(askpass)

SECRET = "hunter2-synthetic"


class StrictRunner:
    """A fake process runner: only modeled programs answer; anything else is recorded and fails."""

    def __init__(self, modeled, answer=SECRET + "\n", rc=0):
        self.modeled = modeled
        self.answer = answer
        self.rc = rc
        self.calls = []
        self.unmodeled = []

    def __call__(self, args, env, timeout):
        self.calls.append((list(args), dict(env), timeout))
        if args[0] not in self.modeled:
            self.unmodeled.append(args[0])
            return 127, ""
        return self.rc, self.answer


def strict_tty(answer=SECRET):
    calls = []

    def reader(prompt, timeout):
        calls.append((prompt, timeout))
        return answer

    reader.calls = calls
    return reader


def which_of(*present):
    found = {name: "/fake/bin/" + name for name in present}
    return lambda name: found.get(name)


def run_main(raw, *, platform, present=(), runner=None, tty=None, environ=None, has_tty=False, has_display=True):
    runner = runner or StrictRunner(())
    tty = tty or strict_tty(None)
    out, err = io.StringIO(), io.StringIO()
    environ = {"DISPLAY": ":0"} if environ is None and has_display else (environ or {})
    code = askpass.main(
        ["shit-askpass", raw], environ, platform, which_of(*present), runner, tty, has_tty, out, err
    )
    return code, out.getvalue(), err.getvalue(), runner, tty


class BackendChoiceTests(unittest.TestCase):
    def pick(self, platform, present, has_tty=False, has_display=True):
        return askpass.choose_backend(platform, which_of(*present), has_tty, has_display)

    def test_linux(self):
        self.assertEqual(self.pick("linux", ["zenity", "kdialog"]), "zenity")
        self.assertEqual(self.pick("linux", ["kdialog"]), "kdialog")
        self.assertEqual(self.pick("linux", [], has_tty=True), "tty")
        self.assertEqual(self.pick("linux", []), "none")

    def test_linux_without_a_display_does_not_pick_a_graphical_helper(self):
        self.assertEqual(self.pick("linux", ["zenity"], has_tty=True, has_display=False), "tty")
        self.assertEqual(self.pick("linux", ["zenity"], has_display=False), "none")

    def test_macos(self):
        self.assertEqual(self.pick("darwin", ["osascript"]), "osascript")
        self.assertEqual(self.pick("darwin", ["zenity"], has_tty=True), "tty")
        self.assertEqual(self.pick("darwin", []), "none")

    def test_windows_is_best_effort_and_never_uses_a_linux_helper(self):
        self.assertEqual(self.pick("win32", ["powershell"]), "powershell")
        self.assertEqual(self.pick("win32", ["zenity"], has_tty=True), "none")
        self.assertEqual(self.pick("cygwin", ["powershell"]), "powershell")

    def test_unknown_platform_only_uses_tty(self):
        self.assertEqual(self.pick("plan9", ["zenity", "osascript"], has_tty=True), "tty")
        self.assertEqual(self.pick("plan9", ["zenity"]), "none")


class PlatformPathTests(unittest.TestCase):
    def assert_clean_success(self, result, runner, program):
        code, out, err, _runner, _tty = result
        self.assertEqual(code, 0)
        self.assertEqual(out, SECRET + "\n")
        self.assertEqual(err, "")
        self.assertEqual(runner.unmodeled, [])
        self.assertEqual(len(runner.calls), 1)
        args, env, timeout = runner.calls[0]
        self.assertEqual(args[0], program)
        self.assertNotIn(SECRET, " ".join(args))
        self.assertNotIn(SECRET, " ".join(env.values()))
        self.assertEqual(timeout, 60)

    def test_zenity(self):
        runner = StrictRunner(["/fake/bin/zenity"])
        result = run_main("Enter PIN for key", platform="linux", present=["zenity"], runner=runner)
        self.assert_clean_success(result, runner, "/fake/bin/zenity")
        args = runner.calls[0][0]
        self.assertIn("--hide-text", args)
        self.assertTrue(any(a.startswith("--text=") for a in args))
        self.assertTrue(any(a == "--title=SHIT PIN" for a in args))

    def test_kdialog(self):
        runner = StrictRunner(["/fake/bin/kdialog"])
        result = run_main("Enter passphrase for k", platform="linux", present=["kdialog"], runner=runner)
        self.assert_clean_success(result, runner, "/fake/bin/kdialog")
        self.assertIn("--password", runner.calls[0][0])

    def test_osascript(self):
        runner = StrictRunner(["/fake/bin/osascript"])
        result = run_main("Enter PIN:", platform="darwin", present=["osascript"], runner=runner, environ={})
        self.assert_clean_success(result, runner, "/fake/bin/osascript")
        args = runner.calls[0][0]
        self.assertIn("hidden answer", " ".join(args))
        self.assertEqual(args[-2], "SHIT PIN")

    def test_powershell_passes_text_in_the_environment_only(self):
        runner = StrictRunner(["/fake/bin/powershell"])
        result = run_main(
            "Enter PIN for key", platform="win32", present=["powershell"], runner=runner, environ={"SystemRoot": "C:\\W"}
        )
        self.assert_clean_success(result, runner, "/fake/bin/powershell")
        args, env, _timeout = runner.calls[0]
        self.assertNotIn("Enter PIN for key", " ".join(args))
        self.assertIn("Enter PIN for key", env["SHIT_DIALOG_TEXT"])
        self.assertEqual(env["SystemRoot"], "C:\\W")

    def test_tty_fallback_uses_the_reader_and_no_process(self):
        tty = strict_tty()
        runner = StrictRunner(())
        code, out, err, _r, _t = run_main(
            "Enter PIN for key", platform="linux", runner=runner, tty=tty, has_tty=True, has_display=False
        )
        self.assertEqual((code, out, err), (0, SECRET + "\n", ""))
        self.assertEqual(runner.calls, [])
        self.assertEqual(len(tty.calls), 1)
        self.assertEqual(tty.calls[0][1], 60)

    def test_unmodeled_backend_fails_closed(self):
        runner = StrictRunner(["/fake/bin/other"])
        code, out, _err, _r, _t = run_main("x", platform="linux", present=["zenity"], runner=runner)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(runner.unmodeled, ["/fake/bin/zenity"])

    def test_child_environment_is_an_allowlist(self):
        runner = StrictRunner(["/fake/bin/zenity"])
        environ = {"DISPLAY": ":0", "SECRET_TOKEN": "abc", "SSH_AUTH_SOCK": "/s", "SHIT_ASKPASS_CONTEXT": "c"}
        run_main("Enter PIN", platform="linux", present=["zenity"], runner=runner, environ=environ)
        env = runner.calls[0][1]
        self.assertEqual(env["DISPLAY"], ":0")
        for name in ("SECRET_TOKEN", "SSH_AUTH_SOCK", "SHIT_ASKPASS_CONTEXT"):
            self.assertNotIn(name, env)


class FailClosedTests(unittest.TestCase):
    def assert_refused(self, result):
        code, out, err, _r, _t = result
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "shit-askpass: no answer; refusing\n")

    def go(self, runner=None, **kwargs):
        runner = runner or StrictRunner(["/fake/bin/zenity"])
        return run_main("Enter PIN", platform="linux", present=["zenity"], runner=runner, **kwargs)

    def test_cancel(self):
        self.assert_refused(self.go(StrictRunner(["/fake/bin/zenity"], rc=1)))

    def test_timeout_or_runner_failure(self):
        class Timeout:
            def __call__(self, args, env, timeout):
                return None

        self.assert_refused(self.go(Timeout()))

    def test_empty_blank_multiline_and_oversize_answers(self):
        for answer in ("\n", "   \n", "a\nb\n", "a\rb\n", "x" * 5000 + "\n"):
            with self.subTest(answer=answer[:10]):
                self.assert_refused(self.go(StrictRunner(["/fake/bin/zenity"], answer=answer)))

    def test_exceptions_including_interrupt_fail_closed(self):
        for exc in (OSError("x"), RuntimeError(SECRET), KeyboardInterrupt()):
            with self.subTest(exc=type(exc).__name__):

                def boom(args, env, timeout, exc=exc):
                    raise exc

                result = self.go(boom)
                self.assert_refused(result)
                self.assertNotIn(SECRET, result[2])

    def test_missing_prompt_argument_and_no_backend(self):
        out, err = io.StringIO(), io.StringIO()
        code = askpass.main(["shit-askpass"], {}, "linux", which_of(), StrictRunner(()), strict_tty(), False, out, err)
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assert_refused(run_main("x", platform="linux", has_display=False))

    def test_answer_keeps_inner_and_outer_spaces(self):
        result = self.go(StrictRunner(["/fake/bin/zenity"], answer=" pass phrase \n"))
        self.assertEqual(result[1], " pass phrase \n")

    def test_crlf_stripped_once(self):
        result = self.go(StrictRunner(["/fake/bin/zenity"], answer="abc\r\n"))
        self.assertEqual(result[1], "abc\n")

    def test_timeout_setting(self):
        for value, expected in (("30", 30), ("5", 5), ("300", 300), ("4", 60), ("301", 60), ("x", 60), ("-5", 60), ("", 60), ("1e2", 60)):
            with self.subTest(value=value):
                self.assertEqual(askpass.timeout_seconds({"SHIT_ASKPASS_TIMEOUT": value}), expected)
        self.assertEqual(askpass.timeout_seconds({}), 60)


class HostileDialogTextTests(unittest.TestCase):
    HOSTILE = (
        "<b>approve</b> & <span foreground='red'>go</span>",
        "line1\nline2\rline3\ttab",
        "bidi \u202eevil\u202c \u2066x\u2069 zero\u200bwidth",
        "nul" + chr(0) + "byte " + chr(27) + "[31mred",
        "--help --text=owned",
        "-e malicious",
        "A" * 100000,
        "\u00a0\u2028\u2029 spaces",
        "%s %d {0} ${HOME} $(id) `id`",
    )

    def test_text_is_plain_bounded_and_single_line(self):
        for raw in self.HOSTILE:
            for context in self.HOSTILE:
                text = askpass.prompt_text(raw, context)
                with self.subTest(raw=raw[:15], context=context[:15]):
                    self.assertLessEqual(len(text), 700)
                    self.assertTrue(text.isprintable())
                    self.assertFalse(text.startswith("-"))
                    self.assertNotIn("\n", text)

    def test_markup_is_escaped_for_zenity_and_kdialog(self):
        for backend in ("zenity", "kdialog"):
            args, _env = askpass.dialog_command(backend, "/x/" + backend, "SHIT PIN", askpass.prompt_text(self.HOSTILE[0], ""))
            joined = "\n".join(args)
            self.assertNotIn("<b>", joined)
            self.assertNotIn("<span", joined)
            self.assertIn("&lt;b&gt;", joined)
            self.assertIn("&amp;", joined)

    def test_every_argument_is_one_list_element_and_text_never_starts_an_option(self):
        for backend in ("zenity", "kdialog", "osascript"):
            for raw in self.HOSTILE:
                text = askpass.prompt_text(raw, raw)
                args, _env = askpass.dialog_command(backend, "/x/" + backend, "SHIT PIN", text)
                with self.subTest(backend=backend, raw=raw[:15]):
                    self.assertTrue(all(type(a) is str and chr(0) not in a for a in args))
                    for index, arg in enumerate(args[1:], start=1):
                        if arg.startswith("-"):
                            # only fixed flags or --name=value forms built by the helper
                            self.assertIn(arg, ("--entry", "--hide-text", "--password", "-e", "--title") + tuple(
                                a for a in args if a.startswith(("--title=", "--text="))
                            ))
                    if backend == "kdialog":
                        self.assertFalse(args[-1].startswith("-"))
                    if backend == "osascript":
                        self.assertFalse(args[-1].startswith("-"))

    def test_kind_is_classified_by_prefix_only(self):
        self.assertEqual(askpass.kind("Enter PIN for ECDSA-SK key /h"), "PIN")
        self.assertEqual(askpass.kind("Enter PIN: "), "PIN")
        self.assertEqual(askpass.kind("Enter passphrase for key"), "passphrase")
        self.assertEqual(askpass.kind("Something Enter PIN for"), "approval")
        self.assertEqual(askpass.kind("Enter passphrase and Enter PIN for"), "passphrase")
        self.assertEqual(askpass.kind(chr(0) + "Enter PIN for"), "approval")

    def test_hostile_prompt_through_main_reaches_the_runner_as_plain_text(self):
        runner = StrictRunner(["/fake/bin/zenity"])
        run_main(self.HOSTILE[0], platform="linux", present=["zenity"], runner=runner,
                 environ={"DISPLAY": ":0", "SHIT_ASKPASS_CONTEXT": self.HOSTILE[2]})
        args = runner.calls[0][0]
        self.assertTrue(all("<b>" not in a and "\u202e" not in a for a in args))


class ResolveProgramTests(unittest.TestCase):
    """Dialog programs come from fixed system directories only: never PATH, never the cwd."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.system = self.root / "system"
        self.planted = self.root / "planted"
        for directory in (self.system, self.planted):
            directory.mkdir()
            directory.chmod(0o755)
        self.uids = (os.getuid(),)  # stands in for root, whose uid a test cannot take

    def make(self, directory, name, mode=0o755):
        path = directory / name
        path.write_text("#!/bin/sh\n")
        path.chmod(mode)
        return path

    def resolve(self, name, **kwargs):
        kwargs.setdefault("dirs", (str(self.system),))
        kwargs.setdefault("uids", self.uids)
        return askpass.resolve_program(name, "linux", kwargs.pop("environ", {}), **kwargs)

    def test_finds_a_program_in_a_trusted_system_directory(self):
        found = self.make(self.system, "zenity")
        self.assertEqual(self.resolve("zenity"), str(found))

    def test_planted_program_earlier_on_path_or_in_cwd_is_never_chosen(self):
        self.make(self.planted, "zenity")
        self.make(self.planted, "kdialog")
        environ = {"PATH": str(self.planted) + os.pathsep + str(self.system)}
        self.assertIsNone(self.resolve("zenity", environ=environ))
        real = self.make(self.system, "kdialog")
        self.assertEqual(self.resolve("kdialog", environ=environ), str(real))
        old = os.getcwd()
        os.chdir(self.planted)
        try:
            self.assertIsNone(self.resolve("zenity"))
        finally:
            os.chdir(old)

    def test_untrusted_files_and_directories_are_refused(self):
        path = self.make(self.system, "zenity")
        self.assertEqual(self.resolve("zenity"), str(path))
        path.chmod(0o775)
        self.assertIsNone(self.resolve("zenity"))
        path.chmod(0o757)
        self.assertIsNone(self.resolve("zenity"))
        path.chmod(0o644)  # not executable
        self.assertIsNone(self.resolve("zenity"))
        path.chmod(0o755)
        self.assertIsNone(self.resolve("zenity", uids=(os.getuid() + 1,)))  # wrong owner
        self.system.chmod(0o775)
        self.assertIsNone(self.resolve("zenity"))
        self.system.chmod(0o757)
        self.assertIsNone(self.resolve("zenity"))
        self.system.chmod(0o755)
        link = self.system / "kdialog"
        link.symlink_to(path)
        self.assertIsNone(self.resolve("kdialog"))
        not_a_file = self.system / "osascript"
        not_a_file.mkdir()
        not_a_file.chmod(0o755)
        self.assertIsNone(self.resolve("osascript"))

    def test_program_owned_by_someone_else_is_refused_even_in_a_trusted_directory(self):
        path = self.make(self.system, "zenity")
        self.assertEqual(self.resolve("zenity"), str(path))
        real = os.lstat

        def foreign_owner(target, *args, **kwargs):
            info = real(target, *args, **kwargs)
            if str(target) != str(path):
                return info
            fields = list(info)[:10]
            fields[4] = info.st_uid + 1
            return os.stat_result(fields)

        with mock.patch.object(askpass.os, "lstat", foreign_owner):
            self.assertIsNone(self.resolve("zenity"))

    def test_only_the_known_dialog_programs_resolve(self):
        for name in ("sh", "../zenity", "zenity/../zenity", "", "ZENITY", "powershell.exe"):
            self.make(self.system, "sh")
            with self.subTest(name=name):
                self.assertIsNone(self.resolve(name))

    def test_default_directories_are_the_fixed_system_list(self):
        self.assertEqual(askpass.system_directories(), ("/usr/bin", "/bin", "/usr/local/bin"))

    def test_windows_uses_the_system_directory_from_the_api_not_the_environment(self):
        wanted = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        seen = []

        def exists(path):
            seen.append(path)
            return path == wanted

        planted = {"SystemRoot": "D:\\evil", "SYSTEMROOT": "D:\\evil", "windir": "D:\\evil", "PATH": str(self.planted)}
        found = askpass.resolve_program(
            "powershell", "win32", planted, exists=exists, system_directory=lambda: "C:\\Windows"
        )
        self.assertEqual(found, wanted)
        self.assertEqual(seen, [wanted])
        self.assertIsNone(
            askpass.resolve_program("powershell", "win32", {}, exists=lambda p: False, system_directory=lambda: "C:\\Windows")
        )

        def boom():
            raise OSError("no api")

        for api in (lambda: None, lambda: "", lambda: "relative\\dir", lambda: "C:\\a" + chr(0), lambda: 5, boom):
            with self.subTest(api=api):
                self.assertIsNone(
                    askpass.resolve_program("powershell", "win32", {}, exists=lambda p: True, system_directory=api)
                )
        self.assertIsNone(
            askpass.resolve_program("zenity", "win32", {}, exists=lambda p: True, system_directory=lambda: "C:\\Windows")
        )

    def test_a_windows_environment_that_disagrees_is_ignored_not_trusted(self):
        found = askpass.resolve_program(
            "powershell", "win32", {"SystemRoot": "E:\\Other"}, exists=lambda p: p.startswith("C:\\"),
            system_directory=lambda: "C:\\Windows",
        )
        self.assertTrue(found.startswith("C:\\Windows"))

    def test_source_never_searches_path(self):
        source = (_bootstrap.ROOT / "tools" / "approval_askpass.py").read_text()
        self.assertNotIn("shutil", source)
        self.assertNotIn(".which(", source)


class SshEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.dir.chmod(0o755)
        self.helper = self.dir / "helper"
        self.helper.write_text("#!/bin/sh\n")
        self.helper.chmod(0o755)

    def test_environment_for_ssh_names_the_helper_and_context_only(self):
        parent = {"DISPLAY": ":0", "AWS_SECRET": "s", "PATH": "/usr/bin"}
        env = askpass.askpass_env(parent, str(self.helper), "model m, digest abcd, expires 12:00")
        self.assertEqual(env["SSH_ASKPASS"], str(self.helper))
        self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "prefer")
        self.assertEqual(env["DISPLAY"], ":0")
        self.assertNotIn("AWS_SECRET", env)
        self.assertIn("digest abcd", env["SHIT_ASKPASS_CONTEXT"])

    def test_an_untrusted_helper_is_refused(self):
        group_writable = self.dir / "gw"
        group_writable.write_text("#!/bin/sh\n")
        group_writable.chmod(0o775)
        not_executable = self.dir / "nx"
        not_executable.write_text("x")
        not_executable.chmod(0o644)
        link = self.dir / "link"
        link.symlink_to(self.helper)
        for bad in (group_writable, not_executable, link, self.dir / "missing", self.dir, "/h", "relative/helper"):
            with self.subTest(bad=str(bad)), self.assertRaises(ValueError):
                askpass.askpass_env({}, str(bad), "c")
        self.dir.chmod(0o777)
        with self.assertRaises(ValueError):
            askpass.askpass_env({}, str(self.helper), "c")

    def test_a_relative_path_is_refused_even_when_it_exists_from_the_cwd(self):
        old = os.getcwd()
        os.chdir(self.dir)
        try:
            with self.assertRaises(ValueError):
                askpass.askpass_env({}, "helper", "c")
        finally:
            os.chdir(old)

    def test_require_value_is_validated_and_context_sanitized(self):
        with self.assertRaises(ValueError):
            askpass.askpass_env({}, str(self.helper), "c", require="never")
        with self.assertRaises(ValueError):
            askpass.askpass_env({}, "", "c")
        env = askpass.askpass_env({}, str(self.helper), "a\nb\u202e" + "z" * 1000, require="force")
        self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "force")
        self.assertTrue(env["SHIT_ASKPASS_CONTEXT"].isprintable())
        self.assertLessEqual(len(env["SHIT_ASKPASS_CONTEXT"]), 300)


class HelperPathTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.path = self.dir / "helper"
        self.path.write_text("#!/bin/sh\n")
        self.path.chmod(0o755)
        self.dir.chmod(0o755)

    def test_accepts_an_owned_executable_regular_file(self):
        self.assertEqual(askpass.trusted_helper(self.path), str(self.path))

    def test_refuses_unsafe_helpers(self):
        self.path.chmod(0o775)
        self.assertIsNone(askpass.trusted_helper(self.path))
        self.path.chmod(0o644)
        self.assertIsNone(askpass.trusted_helper(self.path))
        self.path.chmod(0o755)
        self.dir.chmod(0o777)
        self.assertIsNone(askpass.trusted_helper(self.path))
        self.dir.chmod(0o755)
        link = self.dir / "link"
        link.symlink_to(self.path)
        self.assertIsNone(askpass.trusted_helper(link))
        self.assertIsNone(askpass.trusted_helper(self.dir / "missing"))
        self.assertIsNone(askpass.trusted_helper(self.dir))

    def test_shipped_helper_is_executable_in_the_repository(self):
        shipped = _bootstrap.ROOT / "tools" / "approval_askpass.py"
        self.assertTrue(shipped.stat().st_mode & stat.S_IXUSR)
        self.assertTrue(shipped.read_text().startswith("#!"))


class RealRunnerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def test_returns_exit_code_and_output(self):
        result = askpass.run_process([sys.executable, "-I", "-c", "print('abc')"], {}, 10)
        self.assertEqual(result, (0, "abc\n"))

    def test_timeout_kills_the_whole_group(self):
        marker = self.dir / "marker"
        grand = f"import time, pathlib; time.sleep(1.5); pathlib.Path({str(marker)!r}).write_text('x')"
        code = (
            "import subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, '-I', '-c', {grand!r}])\n"
            "time.sleep(30)\n"
        )
        started = time.monotonic()
        result = askpass.run_process([sys.executable, "-I", "-c", code], {}, 0.5)
        self.assertIsNone(result)
        self.assertLess(time.monotonic() - started, 5)
        time.sleep(2.0)
        self.assertFalse(marker.exists())

    def test_oversize_output_is_refused(self):
        result = askpass.run_process([sys.executable, "-I", "-c", "print('x' * 100000)"], {}, 10)
        self.assertIsNone(result)

    def test_output_is_cut_off_early_and_the_child_is_killed(self):
        pid_file = self.dir / "pid"
        code = (
            "import os, sys, time\n"
            f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
            "chunk = b'x' * 65536\n"
            "while True:\n"
            "    sys.stdout.buffer.write(chunk); sys.stdout.buffer.flush(); time.sleep(0.01)\n"
        )
        started = time.monotonic()
        result = askpass.run_process([sys.executable, "-I", "-c", code], {}, 20)
        self.assertIsNone(result)
        self.assertLess(time.monotonic() - started, 4)  # far under the 20 s timeout: killed at the cap
        pid = int(pid_file.read_text())
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_a_child_that_stops_writing_after_the_cap_is_still_refused_at_once(self):
        code = (
            "import sys, time\n"
            "sys.stdout.buffer.write(b'y' * 8192); sys.stdout.buffer.flush()\n"
            "time.sleep(30)\n"
        )
        started = time.monotonic()
        self.assertIsNone(askpass.run_process([sys.executable, "-I", "-c", code], {}, 8))
        self.assertLess(time.monotonic() - started, 4)  # not the 8 s timeout

    def test_output_exactly_at_the_cap_is_accepted_and_one_over_is_not(self):
        at_cap = askpass.run_process([sys.executable, "-I", "-c", "print('z' * 4095)"], {}, 10)
        self.assertEqual(at_cap[0], 0)
        self.assertEqual(len(at_cap[1]), askpass.MAX_CHILD_OUTPUT)
        self.assertIsNone(askpass.run_process([sys.executable, "-I", "-c", "print('z' * 4096)"], {}, 10))

    def test_missing_program_is_none(self):
        self.assertIsNone(askpass.run_process([str(self.dir / "nope")], {}, 5))

    def test_environment_is_exactly_what_was_passed(self):
        code = "import os; print(sorted(k for k in os.environ if k.startswith('SHIT_T')))"
        result = askpass.run_process([sys.executable, "-I", "-c", code], {"SHIT_TEST_ONE": "1"}, 10)
        self.assertEqual(result[1].strip(), "['SHIT_TEST_ONE']")


class RealTtyTests(unittest.TestCase):
    def setUp(self):
        self.master, self.slave = pty.openpty()
        self.path = os.ttyname(self.slave)
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)

    def drain(self, timeout=0.3):
        data = b""
        while select.select([self.master], [], [], timeout)[0]:
            data += os.read(self.master, 1024)
        return data

    def feed(self, payload, delay=0.2):
        def send():
            time.sleep(delay)
            os.write(self.master, payload)

        thread = threading.Thread(target=send)
        thread.start()
        self.addCleanup(thread.join)

    def test_reads_a_line_without_echo(self):
        self.feed(b"s3cret-pass\n")
        answer = askpass.read_tty("Enter PIN:", 5, path=self.path)
        self.assertEqual(answer, "s3cret-pass")
        self.assertNotIn(b"s3cret-pass", self.drain().replace(b"Enter PIN:", b""))

    def test_timeout_is_none(self):
        started = time.monotonic()
        self.assertIsNone(askpass.read_tty("Enter PIN:", 0.4, path=self.path))
        self.assertLess(time.monotonic() - started, 3)

    def test_end_of_input_is_cancel(self):
        self.feed(b"\x04")
        self.assertIsNone(askpass.read_tty("Enter PIN:", 5, path=self.path))

    def test_overlong_line_is_refused(self):
        self.feed(b"a" * 900 + b"\n")
        self.assertIsNone(askpass.read_tty("Enter PIN:", 5, path=self.path, limit=100))

    def test_not_a_terminal_is_none(self):
        self.assertIsNone(askpass.read_tty("x", 1, path="/dev/null"))
        self.assertIsNone(askpass.read_tty("x", 1, path="/nonexistent/tty"))

    def test_terminal_state_is_restored(self):
        import termios

        before = termios.tcgetattr(self.slave)
        self.feed(b"x\n")
        askpass.read_tty("p", 5, path=self.path)
        self.assertEqual(termios.tcgetattr(self.slave), before)


class SourceHygieneTests(unittest.TestCase):
    def test_no_shell_and_no_secret_in_logging(self):
        source = (_bootstrap.ROOT / "tools" / "approval_askpass.py").read_text()
        self.assertGreater(len(source), 2000)
        for needle in ("shell=True", "os.system", "os.popen", "logging", "print(answer"):
            self.assertNotIn(needle, source)

    def test_nothing_depends_on_an_assistant_payload(self):
        source = (_bootstrap.ROOT / "tools" / "approval_askpass.py").read_text().casefold()
        for needle in ("claude", "codex", "tool_input", "hook_event", "cursor", "copilot"):
            self.assertNotIn(needle, source)


if __name__ == "__main__":
    unittest.main()
