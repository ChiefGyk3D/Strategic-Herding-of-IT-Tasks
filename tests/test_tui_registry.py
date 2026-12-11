"""The TUI action registry and the core-stays-dependency-free guarantee (issue #217).

These tests need no Textual: they prove the registry is plain data, every action maps to a real CLI
command, and the plain CLI still works when the optional `tui` extra is absent."""

import subprocess
import sys
import unittest

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)
from _bootstrap import ROOT

from shit import cli
from shit.tui import registry

BLOCK_TEXTUAL = (
    "import sys; sys.modules['textual'] = None; sys.modules['rich'] = None; "
)


def run_python(code):
    return subprocess.run(
        [sys.executable, "-c", code],
        check=False,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )


class RegistryShape(unittest.TestCase):
    def test_something_is_registered(self):
        self.assertGreaterEqual(len(registry.ACTIONS), 1)

    def test_ids_and_keys_are_unique_and_fields_are_set(self):
        ids = [a.id for a in registry.ACTIONS]
        keys = [a.key for a in registry.ACTIONS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(keys), len(set(keys)))
        for a in registry.ACTIONS:
            self.assertTrue(a.id and a.label and a.key and a.argv)
            self.assertIsInstance(a.argv, tuple)

    def test_every_action_maps_to_a_cli_command(self):
        for a in registry.ACTIONS:
            self.assertIn(a.argv[0], cli.ROUTES, a.id)

    def test_validate_accepts_the_registry(self):
        registry.validate(registry.ACTIONS)

    def test_validate_refuses_an_unmapped_action(self):
        bad = registry.Action("x", "X", "x", ("no-such-command",))
        with self.assertRaises(ValueError):
            registry.validate((bad,))

    def test_validate_refuses_a_duplicate_id_or_key(self):
        a = registry.Action("a", "A", "a", ("doctor",))
        with self.assertRaises(ValueError):
            registry.validate((a, registry.Action("a", "B", "b", ("doctor",))))
        with self.assertRaises(ValueError):
            registry.validate((a, registry.Action("b", "B", "a", ("doctor",))))

    def test_validate_refuses_an_empty_field_or_non_tuple_argv(self):
        with self.assertRaises(ValueError):
            registry.validate((registry.Action("a", "", "a", ("doctor",)),))
        with self.assertRaises(ValueError):
            registry.validate((registry.Action("a", "A", "a", ["doctor"]),))

    def test_run_calls_the_cli_entry_with_the_action_argv(self):
        seen = []
        original = cli.main
        cli.main = lambda argv=None: seen.append(argv) or 7
        try:
            action = registry.ACTIONS[0]
            self.assertEqual(registry.run(action), 7)
        finally:
            cli.main = original
        self.assertEqual(seen, [list(action.argv)])

    def test_get_finds_by_id_and_refuses_unknown(self):
        self.assertIs(registry.get(registry.ACTIONS[0].id), registry.ACTIONS[0])
        with self.assertRaises(KeyError):
            registry.get("no-such-action")


class CoreStaysDependencyFree(unittest.TestCase):
    def test_cli_and_registry_import_without_textual(self):
        done = run_python(
            BLOCK_TEXTUAL + "import shit.cli, shit.tui.registry; print('ok')"
        )
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "ok"), done.stderr)

    def test_importing_cli_and_registry_does_not_load_textual(self):
        done = run_python(
            "import sys, shit.cli, shit.tui.registry; print('textual' in sys.modules)"
        )
        self.assertEqual(done.stdout.strip(), "False", done.stderr)

    def test_cli_version_works_with_the_extra_absent(self):
        done = run_python(
            BLOCK_TEXTUAL
            + "import sys; from shit import cli; sys.exit(cli.main(['--version']))"
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(done.stdout.startswith("shit "))

    def test_a_broken_textual_is_not_reported_as_a_missing_extra(self):
        finder = (
            "class F:\n"
            "    def find_spec(self, name, path=None, target=None):\n"
            "        if name == 'textual':\n"
            "            raise %s\n"
            "sys.meta_path.insert(0, F())\n"
        )
        for raised in (
            "ImportError('broken')",
            "ModuleNotFoundError('x', name='rich')",
        ):
            code = (
                "import sys\n"
                + finder % raised
                + "from shit.tui import launch\nsys.exit(launch())"
            )
            done = run_python(code)
            self.assertNotEqual(done.returncode, 2, done.stderr)
            self.assertNotIn("pip install", done.stderr)
            self.assertIn("Error", done.stderr)

    def test_launching_without_textual_is_a_clear_refusal(self):
        code = (
            "import sys\n"
            "class F:\n"
            "    def find_spec(self, name, path=None, target=None):\n"
            "        if name == 'textual':\n"
            "            raise ModuleNotFoundError(\"No module named 'textual'\", name='textual')\n"
            "sys.meta_path.insert(0, F())\n"
            "from shit.tui import launch\n"
            "sys.exit(launch())"
        )
        done = run_python(code)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn("pip install", done.stderr)


if __name__ == "__main__":
    unittest.main()
