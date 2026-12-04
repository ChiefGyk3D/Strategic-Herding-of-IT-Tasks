# SPDX-License-Identifier: MIT
"""Exercise the watcher with a fake forge adapter."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEAD = "a" * 40


class Watcher(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        (self.path / "config.toml").write_text('''schema_version = 1
[project]
name = "example"
[tracker]
repository = "example/project"
[review]
destination = "example"
[storage]
root = ".shit"
[log]
file = ".shit/events.jsonl"
[local_model]
context_tokens = 32768
[merge_watch]
gate = "CI green"
method = "squash"
forge_cli = "fake-forge"
required_checks = ["CI green"]
wait_seconds = 1
''')
        fake = self.path / "fake-forge"
        fake.write_text('''#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
mode = os.environ.get("FAKE_MODE", "green")
command = sys.argv[3]
head = "a" * 40
if mode == "timeout": time.sleep(2)
if command == "status":
    print(json.dumps({"head": head, "checks": {"CI green": "red" if mode == "red" else "mystery" if mode == "unknown" else "green"}, "unresolved_threads": 1 if mode == "thread" else 0}))
elif command == "head": print(json.dumps({"head": "b" * 40 if mode == "moved" else head}))
elif command == "merge":
    Path(os.environ["RECORD"]).write_text(json.dumps(sys.argv[1:]))
    print(json.dumps({"merged": True}))
''')
        fake.chmod(0o755)

    def invoke(self, mode="green", pr="12", head=HEAD):
        env = os.environ.copy()
        env.update(PATH=str(self.path) + os.pathsep + env["PATH"], FAKE_MODE=mode, RECORD=str(self.path / "record"))
        return subprocess.run(["python3", str(ROOT / "scripts/merge_watch.py"), pr, head], cwd=self.path, env=env, capture_output=True, timeout=5, check=False)

    def test_green_pins_merge(self):
        self.assertEqual(self.invoke().returncode, 0)
        self.assertIn(HEAD, (self.path / "record").read_text())

    def test_guards(self):
        for mode, code in (("red", 1), ("moved", 4), ("thread", 3), ("unknown", 10), ("timeout", 5)):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(mode).returncode, code)
                self.assertFalse((self.path / "record").exists())

    def test_hostile_arguments(self):
        for pr, head in (("1;bad", HEAD), ("1", "a" * 39 + ";")):
            self.assertEqual(self.invoke(pr=pr, head=head).returncode, 2)
        self.assertFalse((self.path / "record").exists())

    def test_bad_forge(self):
        path = self.path / "config.toml"
        path.write_text(path.read_text().replace('fake-forge', '../bad'))
        self.assertEqual(self.invoke().returncode, 2)


if __name__ == "__main__":
    unittest.main()
