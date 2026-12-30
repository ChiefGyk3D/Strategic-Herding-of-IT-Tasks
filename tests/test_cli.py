"""The unified `shit` command (issue #125): every documented subcommand resolves and exit codes pass through."""

import contextlib
import io
import json
import re
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)

from shit import __version__, cli, cli_tasks

ROOT = Path(__file__).resolve().parent.parent

DOCUMENTED = (
    "init", "task", "evidence", "report", "review", "decision", "close", "check", "audit",
    "ready", "idle", "privacy-scan", "threads", "yardstick",
)


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class HelpText(unittest.TestCase):
    def test_task_help_names_the_shit_program(self):
        code, out, _ = run(["task", "--help"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("usage: shit task "), out[:60])
        self.assertNotIn("shit-tasks", out)

    def test_assets_help_exits_zero_with_usage_on_stdout(self):
        for flag in ("--help", "-h"):
            code, out, err = run(["assets", flag])
            self.assertEqual(code, 0, flag)
            self.assertIn("usage: shit assets", out)
            self.assertEqual(err, "")

    def test_assets_bad_arguments_still_exit_two(self):
        code, _, err = run(["assets", "bogus"])
        self.assertEqual(code, 2)
        self.assertIn("usage: shit assets", err)


class Dispatcher(unittest.TestCase):
    def test_every_documented_subcommand_is_routed(self):
        self.assertGreaterEqual(len(DOCUMENTED), 14)
        for name in DOCUMENTED:
            self.assertIn(name, cli.ROUTES, name)

    def test_every_task_command_of_the_task_parser_is_routed(self):
        parser = cli_tasks.build_parser()
        choices = next(a.choices for a in parser._actions if getattr(a, "choices", None))
        self.assertTrue(choices)
        for name in choices:
            self.assertIn(name, cli.ROUTES, name)

    def test_each_route_forwards_its_arguments_and_returns_its_code(self):
        for name in DOCUMENTED:
            module, _ = cli.ROUTES[name]
            with mock.patch.object(module, "main", return_value=37) as m:
                code, _, _ = run([name, "x", "--y"])
            self.assertEqual(code, 37, name)
            self.assertEqual(m.call_count, 1, name)
            expected = [name, "x", "--y"] if cli.ROUTES[name][1] else ["x", "--y"]
            self.assertEqual(m.call_args.args[0], expected, name)

    def test_real_modules_accept_the_forwarded_arguments(self):
        # No mocks: the plan printer proves the argument shape each real main() expects.
        code, out, _ = run(["threads", "list", "owner/name", "1"])
        self.assertEqual(code, 0)
        self.assertIn("threads-plan", out)
        self.assertEqual(run(["threads", "list"])[0], 2)

    def test_exit_codes_pass_through_unchanged(self):
        for code in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13):
            with mock.patch.object(cli_tasks, "main", return_value=code):
                self.assertEqual(run(["check"])[0], code)

    def test_unknown_command_is_a_usage_error_and_is_not_echoed(self):
        code, out, err = run(["frobnicate-secret-word"])
        self.assertEqual(code, 2)
        self.assertNotIn("frobnicate", out + err)
        self.assertIn("usage error", err)

    def test_no_arguments_is_a_usage_error_with_help(self):
        code, out, err = run([])
        self.assertEqual(code, 2)
        self.assertIn("privacy-scan", out + err)

    def test_help_lists_every_command_and_exits_zero(self):
        for flag in ("--help", "-h"):
            code, out, _ = run([flag])
            self.assertEqual(code, 0)
            for name in DOCUMENTED:
                self.assertIn(name, out)

    def test_version(self):
        code, out, _ = run(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"shit {__version__}")
        self.assertRegex(__version__, r"^\d+\.\d+\.\d+$")

    def test_subcommand_help_reaches_the_module(self):
        for name in ("check", "audit", "privacy-scan", "threads", "task", "idle"):
            code, out, _ = run([name, "--help"])
            self.assertEqual(code, 0, name)
            self.assertIn("usage:", out, name)

    def test_unknown_option_before_the_command_is_a_usage_error(self):
        self.assertEqual(run(["--nope", "check"])[0], 2)

    def test_old_module_entry_points_still_work(self):
        for module in ("shit.cli_tasks", "shit.check", "shit.audit", "shit.privacy", "shit.threads"):
            proc = subprocess.run(
                [sys.executable, "-m", module, "--help"],
                cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(proc.returncode, 0, module)

    def test_python_dash_m_shit_runs_the_dispatcher(self):
        proc = subprocess.run(
            [sys.executable, "-m", "shit", "--version"],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), f"shit {__version__}")


class Packaging(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def test_console_script_and_python_floor(self):
        self.assertRegex(self.text, r'(?m)^shit = "shit\.cli:main"$')
        self.assertRegex(self.text, r'requires-python = ">=3\.13"')
        data = tomllib.loads(self.text)
        classifiers = data["project"]["classifiers"]
        self.assertIn("Programming Language :: Python :: 3.13", classifiers)
        self.assertIn("Programming Language :: Python :: 3.14", classifiers)
        self.assertNotIn("Programming Language :: Python :: 3.11", classifiers)
        self.assertNotIn("Programming Language :: Python :: 3.12", classifiers)
        self.assertEqual(data["tool"]["ruff"]["target-version"], "py313")
        self.assertEqual(data["tool"]["mypy"]["python_version"], "3.13")

    def _ci_matrix_values(self, ci_text, key):
        matches = re.findall(rf"(?m)^[ \t]*{re.escape(key)}:\s*'([^']+)'", ci_text)
        self.assertEqual(len(matches), 1, key)
        return json.loads(matches[0])

    def test_ci_python_matrix_is_313_and_314(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertEqual(self._ci_matrix_values(ci, "python-versions"), ["3.13", "3.14"])
        self.assertEqual(self._ci_matrix_values(ci, "pr-python-versions"), ["3.13", "3.14"])
        stripped = re.sub(r"(?m)^[ \t]*python-versions:[^\n]*\n", "", ci)
        self.assertNotEqual(stripped, ci)
        with self.assertRaises(AssertionError):
            self._ci_matrix_values(stripped, "python-versions")

    def test_no_runtime_dependencies_and_pinned_build_backend(self):
        self.assertRegex(self.text, r"(?m)^dependencies = \[\]$")
        self.assertRegex(self.text, r'requires = \["setuptools==\d+\.\d+\.\d+"\]')

    def test_version_comes_from_the_package(self):
        self.assertTrue(re.search(r'version = \{attr = "shit\.__version__"\}', self.text))

    def test_every_package_directory_is_listed(self):
        dirs = {p.parent.name for p in (ROOT / "shit").rglob("__init__.py")}
        self.assertIn("adapters", dirs)
        self.assertRegex(self.text, r'include = \["shit\*"\]')


if __name__ == "__main__":
    unittest.main()
