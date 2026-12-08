<<<<<<< HEAD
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
=======
"""Check that test modules can be imported from a clean tests directory."""

import concurrent.futures
import os
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
DEFAULT = (
    "test_adapters",
    "test_approval",
    "test_attach",
    "test_audit_export",
    "test_check",
    "test_cli",
    "test_cli_approval",
    "test_cli_queue",
    "test_cli_tasks",
    "test_close_cleanup",
    "test_config",
    "test_contracts",
    "test_store_check",
)


def run_module(module):
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["SHIT_TEST_EACH_MODULE_CHILD"] = "1"
    result = subprocess.run(
        [sys.executable, "-m", "unittest", module],
        cwd=TESTS,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    failed_import = (
        "ImportError" in result.stderr
        or "ModuleNotFoundError" in result.stderr
        or (result.returncode == 1 and "Ran " not in result.stderr)
    )
    return module, result.returncode, failed_import


class EachModuleAlone(unittest.TestCase):
    def test_helper_imports_alone(self):
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        result = subprocess.run(
            [sys.executable, "-c", "import _helpers"],
            cwd=TESTS,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_imports(self):
        if os.environ.get("SHIT_TEST_EACH_MODULE_CHILD") == "1":
            return
        modules = (
            sorted(path.stem for path in TESTS.glob("test_*.py"))
            if os.environ.get("SHIT_TEST_EACH_MODULE") == "all"
            else DEFAULT
        )
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(run_module, modules))
        other = [name for name, code, bad in results if code and not bad]
        if other:
            print("Non-import failures: " + ", ".join(other), file=sys.stderr)
        self.assertEqual([name for name, _, bad in results if bad], [])
>>>>>>> origin/main
