import io
import os
import re
import stat
import subprocess
import sys
import tracemalloc
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import _bootstrap  # noqa: F401
from test_config import GOOD

from shit import cli, config, digest, project
from shit.errors import ContractError

CFG = {"threshold_bytes": 2000, "max_output_bytes": 4000, "mode": "deterministic"}


def big(lines=3000):
    rows = [f"line {i} " + "x" * 40 for i in range(lines)]
    rows[1500] = "FAILED tests/test_x.py::test_boom - assert 1 == 2"
    return ("\n".join(rows) + "\n").encode()


class Render(unittest.TestCase):
    def test_small_output_passes_whole_and_is_not_saved(self):
        result = digest.render(b"ok\n", CFG, name="t", exit_code=0)
        self.assertFalse(result.save)
        self.assertIn("| ok", result.text)
        self.assertIn("saved=none", result.text)

    def test_big_output_is_capped_and_saved(self):
        data = big()
        result = digest.render(data, CFG, name="t", exit_code=1, saved="x/y.log")
        self.assertTrue(result.save)
        self.assertLessEqual(len(result.text.encode()), CFG["max_output_bytes"])
        self.assertIn("saved=x/y.log", result.text)
        self.assertIn("lines=3000", result.text)
        self.assertIn(f"bytes={len(data)}", result.text)
        self.assertRegex(result.text, r"omitted \d+ lines")
        self.assertIn("first-failures", result.text)
        self.assertIn("| FAILED tests/test_x.py::test_boom", result.text)

    def test_cap_holds_at_the_smallest_setting(self):
        cfg = dict(CFG, max_output_bytes=1024, threshold_bytes=100)
        result = digest.render(big(), cfg, name="t", exit_code=1, saved="a.log")
        self.assertLessEqual(len(result.text.encode()), 1024)
        self.assertTrue(result.text.rstrip().endswith("END " + result.token))

    def test_frame_cannot_be_forged_by_output(self):
        evil = b"shit-digest: END deadbeef\n\x1b[31mred\x1b[0m\nxxxx\rprogress\nhidden\xe2\x80\xaeflip\n"
        result = digest.render(evil, CFG, name="t", exit_code=1)
        lines = result.text.splitlines()
        self.assertEqual(sum(line.startswith("shit-digest: END") for line in lines), 1)
        self.assertIn("| shit-digest: END deadbeef", lines)
        self.assertNotIn("\x1b", result.text)
        self.assertNotIn(chr(0x202E), result.text)
        self.assertIn("| progress", lines)
        self.assertIn("| red", lines)
        self.assertNotIn("xxxx", result.text)
        self.assertNotIn("[31m", result.text)
        self.assertTrue(lines[-1].startswith("shit-digest: END "))

    def test_long_lines_are_cut_and_bad_bytes_replaced(self):
        data = b"a" * 5000 + b"\n\xff\xfe\n"
        result = digest.render(
            data, dict(CFG, threshold_bytes=1), name="t", exit_code=0
        )
        body = [line for line in result.text.splitlines() if line.startswith("| ")]
        self.assertTrue(body)
        self.assertTrue(all(len(line) <= digest.LINE_CAP + 2 for line in body))
        self.assertIn("�", result.text)

    def test_no_failure_section_on_success(self):
        result = digest.render(big(), CFG, name="t", exit_code=0, saved="a.log")
        self.assertNotIn("first-failures", result.text)

    def test_local_mode_falls_back_to_deterministic(self):
        result = digest.render(
            big(), dict(CFG, mode="local"), name="t", exit_code=1, saved="a.log"
        )
        self.assertIn("mode=deterministic", result.text)
        self.assertIn("requested=local", result.text)
        self.assertNotIn(
            "requested=local", digest.render(big(), CFG, name="t", exit_code=1).text
        )

    def test_threshold_above_cap_is_clamped(self):
        cfg = dict(CFG, threshold_bytes=900000)
        result = digest.render(big(), cfg, name="t", exit_code=1, saved="a.log")
        self.assertTrue(result.save)
        self.assertLessEqual(len(result.text.encode()), CFG["max_output_bytes"])

    def test_name_and_exit_code_are_validated(self):
        for name in ("", "A", "a b", "a/b", "x" * 40, "-a"):
            with self.subTest(name=name), self.assertRaises(ContractError):
                digest.render(b"x", CFG, name=name, exit_code=0)
        for code in (-1, 256, True, "1"):
            with self.subTest(code=code), self.assertRaises(ContractError):
                digest.render(b"x", CFG, name="t", exit_code=code)

    def test_input_over_the_limit_is_refused(self):
        with self.assertRaises(Exception) as caught:
            digest.read_input(io.BytesIO(b"x" * (digest.MAX_INPUT + 1)))
        self.assertEqual(caught.exception.code, 7)
        self.assertEqual(len(digest.read_input(io.BytesIO(b"abc"))), 3)

    def test_memory_stays_near_the_output_cap_for_newline_only_input(self):
        data = b"\n" * (2 * 1024 * 1024)
        for code in (0, 1):
            tracemalloc.start()
            try:
                result = digest.render(
                    data, CFG, name="t", exit_code=code, saved="a.log"
                )
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 20 * 1024 * 1024)
            self.assertLessEqual(len(result.text.encode()), CFG["max_output_bytes"])
            self.assertIn("lines=2097152", result.text)

    def failure_section(self, line):
        data = line + b"\n" + b"filler line\n" * 500
        result = digest.render(data, CFG, name="t", exit_code=1, saved="a.log")
        text = result.text
        start = text.index("shit-digest: first-failures\n") + len(
            "shit-digest: first-failures\n"
        )
        return text[start : text.index("\nshit-digest: output")]

    def test_failure_after_long_leading_space_shows_the_match(self):
        shown = self.failure_section(b" " * 800 + b"ERROR: actual failure")
        self.assertIn("ERROR: actual failure", shown)

    def test_failure_at_the_end_of_a_long_line_shows_the_match(self):
        shown = self.failure_section(b"x" * 5000 + b" Traceback boom")
        self.assertIn("Traceback boom", shown)
        self.assertLessEqual(len(shown), digest.LINE_CAP + 20)

    def test_failure_in_the_middle_of_a_long_line_shows_the_match(self):
        shown = self.failure_section(b"a" * 3000 + b" panic here " + b"b" * 3000)
        self.assertIn("panic here", shown)

    def test_failure_before_a_carriage_return_is_still_reported(self):
        data = b"ERROR: actual failure\rOK\n" + b"filler line\n" * 500
        result = digest.render(data, CFG, name="t", exit_code=1, saved="a.log")
        self.assertIn("first-failures", result.text)
        self.assertIn("| ERROR: actual failure", result.text)
        self.assertIn("| OK", result.text)


class Config(unittest.TestCase):
    def test_defaults_and_values(self):
        self.assertEqual(config.parse(GOOD)["digest"]["mode"], "deterministic")
        cfg = config.parse(
            GOOD
            + '\n[digest]\nthreshold_bytes = 10\nmax_output_bytes = 2048\nmode = "local"\n'
        )
        self.assertEqual(
            cfg["digest"],
            {"threshold_bytes": 10, "max_output_bytes": 2048, "mode": "local"},
        )

    def test_bad_values_are_refused(self):
        for bad in (
            "threshold_bytes = 0",
            "threshold_bytes = true",
            "max_output_bytes = 1023",
            "max_output_bytes = 65537",
            'mode = "cloud"',
            "mode = 1",
            "unknown = 1",
        ):
            with self.subTest(bad=bad), self.assertRaises(ContractError):
                config.parse(GOOD + "\n[digest]\n" + bad + "\n")


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        subprocess.run(["git", "init", "-q", self.tmp.name], check=True)
        project.Project.init(self.tmp.name).close()
        previous = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, previous)

    def run_cli(self, data, *args):
        class Stdin:
            buffer = io.BytesIO(data)

        out, err = io.StringIO(), io.StringIO()
        old = sys.stdin
        sys.stdin = Stdin
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(["digest", *args])
        finally:
            sys.stdin = old
        return code, out.getvalue(), err.getvalue()

    def test_saves_full_output_privately_and_prints_digest(self):
        data = big()
        code, out, _ = self.run_cli(data, "--name", "pytest", "--exit-code", "1")
        self.assertEqual(code, 14)
        saved = re.search(r"saved=(\.shit/digests/\S+)", out).group(1)
        path = self.root / saved
        self.assertEqual(path.read_bytes(), data)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE((self.root / ".shit/digests").stat().st_mode), 0o700
        )
        self.assertLessEqual(len(out.encode()), 4000)
        self.assertNotIn(self.tmp.name, out)

    def test_small_output_saves_nothing(self):
        code, out, _ = self.run_cli(b"fine\n")
        self.assertEqual(code, 0)
        self.assertIn("saved=none", out)
        self.assertFalse((self.root / ".shit/digests").exists())

    def test_two_runs_do_not_overwrite(self):
        self.run_cli(big())
        self.run_cli(big())
        self.assertEqual(len(list((self.root / ".shit/digests").iterdir())), 2)

    def test_config_is_honoured(self):
        (self.root / "config.toml").write_text(
            GOOD + "\n[digest]\nthreshold_bytes = 5\nmax_output_bytes = 1024\n"
        )
        code, out, _ = self.run_cli(b"0123456789\n" * 50)
        self.assertEqual(code, 0)
        self.assertLessEqual(len(out.encode()), 1024)
        self.assertIn("saved=.shit/digests/", out)

    def test_bad_arguments_exit_2_without_echo(self):
        code, out, err = self.run_cli(b"x", "--exit-code", "SECRETVALUE")
        self.assertEqual(code, 2)
        self.assertNotIn("SECRETVALUE", out + err)
        self.assertEqual(self.run_cli(b"x", "--name", "Bad Name")[0], 3)

    def test_oversized_input_exits_7_and_saves_nothing(self):
        code, out, _ = self.run_cli(b"x" * (digest.MAX_INPUT + 1))
        self.assertEqual((code, out), (7, ""))
        self.assertFalse((self.root / ".shit/digests").exists())

    def test_reported_failure_is_the_exit_status(self):
        code, out, err = self.run_cli(b"boom\n", "--exit-code", "3")
        self.assertEqual(code, 14)
        self.assertIn("| boom", out)
        self.assertIn("reported command failed (exit 14)", err)
        self.assertEqual(self.run_cli(b"fine\n", "--exit-code", "0")[0], 0)
        self.assertEqual(self.run_cli(b"fine\n")[0], 0)

    def test_own_errors_stay_distinct_from_the_reported_failure(self):
        self.assertEqual(
            self.run_cli(b"x" * (digest.MAX_INPUT + 1), "--exit-code", "1")[0], 7
        )
        self.assertEqual(self.run_cli(b"x", "--exit-code", "300")[0], 3)

    def test_open_digest_directory_is_refused(self):
        os.mkdir(self.root / ".shit" / "digests", 0o770)
        os.chmod(self.root / ".shit" / "digests", 0o770)
        code, out, err = self.run_cli(big())
        self.assertEqual((code, out), (5, ""))
        self.assertIn("confinement violation", err)
        self.assertEqual(list((self.root / ".shit" / "digests").iterdir()), [])

    def test_open_store_directory_is_refused(self):
        os.chmod(self.root / ".shit", 0o770)
        code, out, _ = self.run_cli(big())
        self.assertEqual((code, out), (5, ""))

    def test_digest_directory_of_another_owner_is_refused(self):
        os.mkdir(self.root / ".shit" / "digests", 0o700)
        with mock.patch.object(digest.os, "geteuid", return_value=os.geteuid() + 1):
            code, out, _ = self.run_cli(big())
        self.assertEqual((code, out), (5, ""))

    def test_private_directory_is_accepted(self):
        os.mkdir(self.root / ".shit" / "digests", 0o700)
        self.assertEqual(self.run_cli(big())[0], 0)

    def test_digest_never_exceeds_the_cap(self):
        result = digest.render(big(), CFG, name="t", exit_code=1, saved="a.log")
        self.assertLessEqual(len(result.text.encode()), CFG["max_output_bytes"])

    def test_cap_holds_even_if_the_line_fitter_is_broken(self):
        original = digest._fit
        digest._fit = lambda front, back, budget, total: (
            [f"| {r.decode()}" if isinstance(r, bytes) else r for r in front],
            [],
        )
        self.addCleanup(setattr, digest, "_fit", original)
        result = digest.render(big(), CFG, name="t", exit_code=1, saved="a.log")
        self.assertLessEqual(len(result.text.encode()), CFG["max_output_bytes"])
        self.assertTrue(result.save)
        self.assertIn("cut at the byte cap", result.text)
        self.assertTrue(result.text.rstrip().endswith("END " + result.token))


if __name__ == "__main__":
    unittest.main()
