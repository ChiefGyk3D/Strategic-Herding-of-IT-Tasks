"""Check that package modules can be imported in fresh interpreters."""

import pkgutil
import subprocess
import sys
import unittest

import _bootstrap

import shit


def failed_imports(names):
    failures = []
    for name in names:
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import importlib, sys; importlib.import_module(sys.argv[1])",
                    name,
                ],
                cwd=_bootstrap.ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            if result.returncode:
                failures.append(name)
        except (OSError, subprocess.TimeoutExpired):
            failures.append(name)
    return failures


class ModuleIsolationTests(unittest.TestCase):
    def test_each_module_alone(self):
        names = [
            item.name
            for item in pkgutil.walk_packages(shit.__path__, "shit.")
            if item.name != "shit.__main__"
        ]
        self.assertTrue(names)
        self.assertEqual(failed_imports(names), [])

    def test_missing_module_is_reported(self):
        self.assertEqual(
            failed_imports(["shit.no_such_module"]), ["shit.no_such_module"]
        )
