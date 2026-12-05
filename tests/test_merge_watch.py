# SPDX-License-Identifier: MIT
"""Exercise the watcher with a fake forge adapter."""
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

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
env_pass = ["FAKE_MODE", "RECORD", "RAW_STATUS", "RAW_COMMAND", "LISTED_TOKEN"]
''')
        fake = self.path / "fake-forge"
        fake.write_text('''#!/usr/bin/env python3
import json, os, signal, sys, time
from pathlib import Path
mode = os.environ.get("FAKE_MODE", "green")
Path(os.environ["RECORD"] + ".env").write_text(json.dumps(sorted(os.environ)))
command = sys.argv[3]
with open(os.environ["RECORD"] + ".calls", "a") as calls: calls.write(command + "\\n")
with open(os.environ["RECORD"] + ".args", "a") as args: args.write(json.dumps(sys.argv[1:]) + "\\n")
if command == "gatefiles" and sys.argv[4].endswith(".py") and mode == "script_failure": sys.exit(1)
if command == "gatefiles" and sys.argv[4].endswith(".py") and mode == "script_raw":
    sys.stdout.write(os.environ["RAW_STATUS"])
    sys.exit(0)
if command == "gatefiles" and mode == "second_failure" and sys.argv[4] == "ci/second.yml": sys.exit(1)
head = "a" * 40
if command == "gatefiles" and mode == "gate_failure":
    print(json.dumps({"head": head, "path": sys.argv[4], "content": "ok"}))
    sys.exit(1)
if command == "gatefiles" and mode == "gate_timeout": time.sleep(2)
if command == "gatefiles" and mode == "gate_invalid_utf8":
    sys.stdout.buffer.write(b'{"head":"' + head.encode() + b'","path":"ci/gate.yml","content":"' + bytes([255]) + b'"}')
    sys.exit(0)
if mode == "raw" and command == os.environ.get("RAW_COMMAND", "status"):
    sys.stdout.write(os.environ["RAW_STATUS"])
    sys.exit(0)
if mode == "ignore_term":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    time.sleep(2)
    Path(os.environ["RECORD"]).write_text("survived")
    sys.exit(0)
if mode == "escaped":
    pid = os.fork()
    if pid == 0:
        os.setsid()
        time.sleep(2)
        Path(os.environ["RECORD"]).write_text("survived")
        os._exit(0)
    time.sleep(10)
if mode == "descendant":
    pid = os.fork()
    if pid == 0:
        time.sleep(2)
        Path(os.environ["RECORD"]).write_text("survived")
        os._exit(0)
    Path(os.environ["RECORD"] + ".pid").write_text(str(pid))
    time.sleep(10)
if mode == "success_child" and command == "status":
    if os.fork() == 0:
        time.sleep(2)
        Path(os.environ["RECORD"] + ".child").write_text("survived")
        os._exit(0)
if mode == "pending" and command == "status":
    count_file = Path(os.environ["RECORD"] + ".count")
    count = int(count_file.read_text()) + 1 if count_file.exists() else 1
    count_file.write_text(str(count))
    print(json.dumps({"head": head, "checks": {"CI green": "pending" if count == 1 else "green"}, "unresolved_threads": 0}))
    sys.exit(0)
if command == "merge" and mode.startswith("merge_"):
    Path(os.environ["RECORD"]).write_text("merged")
    if mode == "merge_error":
        print("canarytoken", file=sys.stderr)
        sys.exit(1)
    if mode == "merge_timeout": time.sleep(2)
    if mode == "merge_empty": print("{}")
    if mode == "merge_invalid": print("canarytoken{")
    if mode == "merge_utf8": sys.stdout.buffer.write(bytes([255]))
    if mode == "merge_large": print("x" * 65536)
    sys.exit(0)
if mode in ("race", "rules_changed") and command == "merge":
    sys.exit(1)  # Adapter refuses a changed head or forge rules at merge time.
if mode == "hostile_error":
    print("canarytoken", file=sys.stderr)
    sys.exit(1)
if mode == "timeout": time.sleep(2)
if command == "status":
    print(json.dumps({"head": head, "checks": {"CI green": "red" if mode == "red" else "mystery" if mode == "unknown" else "green"}, "unresolved_threads": 1 if mode == "thread" else 0}))
elif command == "gatefiles": print(json.dumps({"head": head, "path": sys.argv[4], "content": Path(os.environ["RECORD"] + "." + Path(sys.argv[4]).name).read_text()}))
elif command == "changed": print(json.dumps({"head": head, "changes": []}))
elif command == "head": print(json.dumps({"head": "b" * 40 if mode in ("moved", "moves_after_status") else head}))
elif command == "merge":
    Path(os.environ["RECORD"]).write_text(json.dumps(sys.argv[1:]))
    print(json.dumps({"merged": True}))
''')
        fake.chmod(0o755)
        self.workflow("gate.yml", "python3 ci/check.py")
        self.workflow("second.yml", "python3 ci/check.py")
        (self.path / "record.check.py").write_text("SCRIPT_CONTENT_SECRET")

    def workflow(self, name, command, prefix=""):
        (self.path / ("record." + name)).write_text(
            prefix + "jobs:\n  gate:\n    steps:\n      - run: " + command + "\n")

    def invoke(self, mode="green", pr="12", head=HEAD, raw=None, raw_command="status", allowance=None, setup=()):
        env = os.environ.copy()
        env.update(PATH=str(self.path) + os.pathsep + env["PATH"], FAKE_MODE=mode, RECORD=str(self.path / "record"), LISTED_TOKEN="listed", UNLISTED_TOKEN="secret")
        if raw is not None:
            env["RAW_STATUS"] = raw
            env["RAW_COMMAND"] = raw_command
        return subprocess.run(["python3", str(ROOT / "scripts/merge_watch.py"), pr, head] + (["--allow-gate-change", allowance] if allowance is not None else []) + [item for pair in setup for item in ("--allow-setup-line", *pair)], cwd=self.path, env=env, capture_output=True, timeout=5, check=False)

    def assert_usage_guard_refuses(self, args):
        env = os.environ.copy()
        env.update(PATH=str(self.path) + os.pathsep + env["PATH"], RECORD=str(self.path / "record"))
        result = subprocess.run(["python3", str(ROOT / "scripts/merge_watch.py"), *args],
                                cwd=self.path, env=env, capture_output=True, timeout=5, check=False)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"usage or config error\n")
        calls = self.path / "record.calls"
        self.assertNotIn("merge", calls.read_text().splitlines() if calls.exists() else [])
        self.assertFalse(calls.exists(), "usage error must precede all forge calls")

    def test_allowance_notices_only_after_success(self):
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text() + 'grammar_setup_installers = ["apt-get"]\n')
        line = "apt-get install x"
        self.workflow("gate.yml", "|\n          " + line + "\n          python3 ci/check.py\n")
        result = self.invoke("script_failure", setup=[(HEAD, line)])
        self.assertEqual((result.returncode, result.stdout, result.stderr), (10, b"", b"needs a human\n"))
        self.assertEqual((self.path / "record.calls").read_text().splitlines().count("merge"), 0)
        raw = json.dumps({"head": HEAD, "changes": [{"status": "modified", "path": "ci/gate.yml"}]})
        result = self.invoke("raw", raw=raw, raw_command="changed", allowance=HEAD, setup=[(HEAD, line)])
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, b"gate change allowance used\nsetup line allowance used\nmerged\n", b""))
        self.workflow("gate.yml", "python3 ci/check.py; false")
        result = self.invoke("raw", raw=raw, raw_command="changed", allowance=HEAD)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (12, b"", b"gate workflow refused: shell syntax; needs a human\n"))

    def test_merge_spawn_failures_and_interrupt(self):
        self.enable_gate()
        launcher = """import runpy, subprocess, sys
original = subprocess.Popen
kind, script = sys.argv[1:]
def popen(args, *a, **kw):
    if args[-3] == 'merge':
        raise {'missing': FileNotFoundError, 'denied': PermissionError,
               'subprocess': subprocess.SubprocessError, 'interrupt': KeyboardInterrupt}[kind]()
    return original(args, *a, **kw)
subprocess.Popen = popen
sys.argv = [script, '12', 'a' * 40]
runpy.run_path(script, run_name='__main__')
"""
        env = os.environ.copy()
        env.update(PATH=str(self.path) + os.pathsep + env["PATH"], RECORD=str(self.path / "record"))
        for kind in ("missing", "denied", "subprocess", "interrupt"):
            with self.subTest(kind=kind):
                (self.path / "record.calls").unlink(missing_ok=True)
                result = subprocess.run(["python3", "-c", launcher, kind, str(ROOT / "scripts/merge_watch.py")],
                                        cwd=self.path, env=env, capture_output=True, timeout=5, check=False)
                code = 13 if kind == "interrupt" else 10
                message = (b"merge outcome unknown; check the forge, do not replay; needs a human\n"
                           if code == 13 else b"needs a human\n")
                self.assertEqual((result.returncode, result.stdout, result.stderr), (code, b"", message))
                calls = (self.path / "record.calls").read_text().splitlines()
                self.assertIn("status", calls)
                self.assertIn("changed", calls)
                self.assertNotIn("merge", calls)

    def test_success_output_is_one_write_and_flushed(self):
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text() + 'grammar_setup_installers = ["apt-get"]\n')
        line = "apt-get install x"
        self.workflow("gate.yml", "|\n          " + line + "\n          python3 ci/check.py\n")
        launcher = r"""import runpy, sys
class Stream:
    def write(self, text):
        if sys.argv[1] == 'broken': raise BrokenPipeError()
        with open(sys.argv[2], 'a') as f: f.write('W' + repr(text) + '\n')
        return len(text)
    def flush(self):
        with open(sys.argv[2], 'a') as f: f.write('F\n')
mode, record, script = sys.argv[1:4]
sys.stdout = Stream()
sys.argv = [script, '12', 'a' * 40, '--allow-gate-change', 'a' * 40,
            '--allow-setup-line', 'a' * 40, 'apt-get install x']
runpy.run_path(script, run_name='__main__')
"""
        # Preserve the mode and record independently of the watcher's argument rewrite.
        launcher = launcher.replace("if sys.argv[1] == 'broken'", "if mode == 'broken'").replace(
            "open(sys.argv[2], 'a')", "open(record, 'a')")
        env = os.environ.copy()
        env.update(PATH=str(self.path) + os.pathsep + env["PATH"], RECORD=str(self.path / "record"),
                   FAKE_MODE="raw", RAW_COMMAND="changed", RAW_STATUS=json.dumps(
                       {"head": HEAD, "changes": [{"status": "modified", "path": "ci/gate.yml"}]}))
        for mode in ("normal", "broken"):
            with self.subTest(mode=mode):
                capture = self.path / "writes"
                capture.unlink(missing_ok=True)
                result = subprocess.run(["python3", "-c", launcher, mode, str(capture),
                                         str(ROOT / "scripts/merge_watch.py")], cwd=self.path, env=env,
                                        capture_output=True, timeout=5, check=False)
                if mode == "normal":
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
                    self.assertEqual(capture.read_text().splitlines(),
                                     ["W'gate change allowance used\\nsetup line allowance used\\nmerged\\n'", "F", "F"])
                else:
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (13, b"", b"merge outcome unknown; check the forge, do not replay; needs a human\n"))
                    self.assertNotIn("W", capture.read_text() if capture.exists() else "")

    def test_merge_failures_are_ambiguous(self):
        for mode in ("merge_error", "merge_timeout", "merge_empty", "merge_invalid", "merge_utf8", "merge_large"):
            with self.subTest(mode=mode):
                (self.path / "record.calls").unlink(missing_ok=True)
                result = self.invoke(mode)
                self.assertEqual(result.returncode, 13)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, b"merge outcome unknown; check the forge, do not replay; needs a human\n")
                self.assertEqual((self.path / "record.calls").read_text().splitlines().count("merge"), 1)
                self.assertTrue((self.path / "record").exists())

    def test_hostile_base_exceptions_are_sanitized(self):
        self.enable_gate()
        launcher = """import runpy, sys
sys.path.insert(0, sys.argv[1])
sys.path.insert(0, str(__import__("pathlib").Path(sys.argv[1]).parent))
import gate_grammar, subprocess
kind, where, script = sys.argv[2:5]
def fail(*args, **kwargs):
    raise SystemExit('canary') if kind == 'exit' else KeyboardInterrupt('canary')
if where == 'grammar':
    gate_grammar.scan_workflow = fail
else:
    original = subprocess.Popen
    def popen(args, *a, **kw):
        if (where == 'merge' and args[-3] == 'merge') or (where == 'pre' and args[3] == 'status'): fail()
        return original(args, *a, **kw)
    subprocess.Popen = popen
sys.argv = [script, '12', 'a' * 40]
runpy.run_path(script, run_name='__main__')
"""
        env = os.environ.copy()
        env.update(PATH=str(self.path) + os.pathsep + env["PATH"], RECORD=str(self.path / "record"))
        for where in ("grammar", "merge", "pre"):
            for kind in ("exit", "interrupt"):
                with self.subTest(where=where, kind=kind):
                    result = subprocess.run(["python3", "-c", launcher, str(ROOT / "scripts"), kind, where,
                                             str(ROOT / "scripts/merge_watch.py")], cwd=self.path, env=env,
                                            capture_output=True, timeout=5, check=False)
                    code = 13 if where == "merge" else 10
                    message = b"needs a human\n" if code == 10 else b"merge outcome unknown; check the forge, do not replay; needs a human\n"
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (code, b"", message))

    def test_import_failures_are_sanitized(self):
        scripts = self.path / "scripts"
        shutil.copytree(ROOT / "scripts", scripts)
        shutil.copytree(ROOT / "shit", self.path / "shit")
        for path, content in ((scripts / "gate_grammar.py", 'raise RuntimeError("canary")'),
                              (scripts / "gate_grammar.py", 'import sys; sys.exit("canary")'),
                              (self.path / "shit/config.py", 'raise RuntimeError("canary")')):
            with self.subTest(path=path, content=content):
                original = path.read_text()
                path.write_text(content)
                result = subprocess.run(["python3", str(scripts / "merge_watch.py")], cwd=self.path, capture_output=True, timeout=5, check=False)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (10, b"", b"needs a human\n"))
                path.write_text(original)

    def test_argument_count_guard_refuses_zero_and_one_argument(self):
        for args in ([], ["12"]):
            with self.subTest(args=args):
                self.assert_usage_guard_refuses(args)

    def test_unknown_option_guard_refuses_unrecognized_option(self):
        self.assert_usage_guard_refuses(["12", HEAD, "--allow-foo"])

    def test_setup_installers_guard_refuses_empty_installers(self):
        line = "sudo apt-get install -y python3"
        self.assert_usage_guard_refuses(["12", HEAD, "--allow-setup-line", HEAD, line])
    def test_setup_installers_guard_refuses_invalid_grammar(self):
        config = self.path / "config.toml"
        config.write_text(config.read_text() + 'grammar_setup_installers = ["apt-get"]\n')
        self.assert_usage_guard_refuses(["12", HEAD, "--allow-setup-line", HEAD, "apt-get install -o x"])

    def enable_gate(self):
        path = self.path / "config.toml"
        path.write_text(path.read_text() + 'protect_paths = ["ci/"]\ngate_files = ["ci/gate.yml"]\ngrammar_max_bytes = 1024\ngrammar_max_lines = 10\n')

    def test_exit_contract_matches_documentation(self):
        spec = importlib.util.spec_from_file_location("merge_watch_contract", ROOT / "scripts/merge_watch.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        import re
        page = (ROOT / "docs/merge-watch.md").read_text()
        section = page.split("## Exit code contract", 1)[1].split("\n\nThe [grammar design]", 1)[0]
        rows = re.findall(r"^\| (\d+) \| `([^`]+)` \|", section, re.MULTILINE)
        self.assertEqual(rows, [(str(code), message) for code, messages in module.EXIT_MESSAGES.items() for message in messages])
        for notice in module.NOTICE_MESSAGES:
            self.assertEqual(section.count(f"`{notice}`"), 1)
        for name in module.REFUSAL_MESSAGES:
            self.assertEqual(page.lower().count(f"**{name}:**"), 1)

    def test_hostile_output_all_exits_and_merge_counts(self):
        spec = importlib.util.spec_from_file_location("merge_watch_output", ROOT / "scripts/merge_watch.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text().replace('name = "example"', 'name = "canarytoken"') + 'grammar_setup_installers = ["apt-get"]\n')
        canary = "canarytoken"
        cases = [("green", 0), ("red", 1), ("thread", 3), ("moved", 4), ("timeout", 5), ("unknown", 10), ("hostile_error", 10)]
        for mode, code in cases:
            with self.subTest(code=code):
                (self.path / "record.calls").unlink(missing_ok=True)
                result = self.invoke(mode)
                self.assertEqual(result.returncode, code)
                self.assertEqual((self.path / "record.calls").read_text().splitlines().count("merge"), int(code == 0))
                if code == 0:
                    self.assertEqual(json.loads((self.path / "record").read_text())[-1], HEAD)
                self.assertNotIn(canary.encode(), result.stdout + result.stderr)
                self.assertTrue(set(result.stdout.decode().splitlines()) <= {module.EXIT_MESSAGES[0][0], *module.NOTICE_MESSAGES})
                self.assertTrue(set(result.stderr.decode().splitlines()) <= module.FIXED_MESSAGES - {module.EXIT_MESSAGES[0][0], *module.NOTICE_MESSAGES})
        cases = {"workflow shape": ("python3 ci/canarytoken.py", "canarytoken: bad\n"),
                 "expression": ("python3 ci/canarytoken.py", "# ${{ canarytoken }}\n"),
                 "shell syntax": ("python3 ci/canarytoken.py;canarytoken", ""),
                 "unprotected script": ("python3 elsewhere/canarytoken.py", ""),
                 "unsupported command": ("canarytoken ci/check.py", "")}
        for klass, (command, prefix) in cases.items():
            with self.subTest(code=12, klass=klass):
                self.workflow("gate.yml", command, prefix)
                (self.path / "record.calls").unlink(missing_ok=True)
                result = self.invoke()
                self.assertEqual(result.returncode, 12)
                self.assertEqual(result.stderr.decode().strip(), module.REFUSAL_MESSAGES[klass])
                self.assertEqual((self.path / "record.calls").read_text().splitlines().count("merge"), 0)
                self.assertNotIn(canary.encode(), result.stdout + result.stderr)
                self.assertTrue(set(result.stdout.decode().splitlines()) <= {module.EXIT_MESSAGES[0][0], *module.NOTICE_MESSAGES})
                self.assertTrue(set(result.stderr.decode().splitlines()) <= module.FIXED_MESSAGES - {module.EXIT_MESSAGES[0][0], *module.NOTICE_MESSAGES})
        self.workflow("gate.yml", "apt-get install canarytoken", "name: canarytoken\n")
        gate = self.path / "record.gate.yml"
        gate.write_text(gate.read_text().replace("- run:", "- name: canarytoken\n        run:"))
        (self.path / "record.calls").unlink(missing_ok=True)
        result = self.invoke(setup=[(HEAD, "apt-get install canarytoken")])
        self.assertEqual(result.returncode, 0)
        self.assertEqual((self.path / "record.calls").read_text().splitlines().count("merge"), 1)
        self.assertEqual(json.loads((self.path / "record").read_text())[-1], HEAD)
        self.assertNotIn(canary.encode(), result.stdout + result.stderr)
        self.assertTrue(set(result.stdout.decode().splitlines()) <= {module.EXIT_MESSAGES[0][0], *module.NOTICE_MESSAGES})
        self.assertTrue(set(result.stderr.decode().splitlines()) <= module.FIXED_MESSAGES - {module.EXIT_MESSAGES[0][0], *module.NOTICE_MESSAGES})
        for code, kwargs in ((2, {"pr": canary}), (10, {"mode": "raw", "raw": canary}),
                             (11, {"mode": "raw", "raw_command": "changed", "raw": json.dumps({"head": HEAD, "changes": [{"status": "modified", "path": "ci/gate.yml"}]})})):
            with self.subTest(code=code):
                (self.path / "record.calls").unlink(missing_ok=True)
                result = self.invoke(**kwargs)
                self.assertEqual(result.returncode, code)
                calls = self.path / "record.calls"
                self.assertEqual(calls.read_text().splitlines().count("merge") if calls.exists() else 0, 0)
                self.assertNotIn(canary.encode(), result.stdout + result.stderr)
                self.assertTrue(set(result.stdout.decode().splitlines()) <= {module.EXIT_MESSAGES[0][0], *module.NOTICE_MESSAGES})
                self.assertTrue(set(result.stderr.decode().splitlines()) <= module.FIXED_MESSAGES - {module.EXIT_MESSAGES[0][0], *module.NOTICE_MESSAGES})

    def test_setup_allowance_counts(self):
        self.enable_gate()
        config = self.path / 'config.toml'
        config.write_text(config.read_text() + 'grammar_setup_installers = ["apt-get"]\n')
        line = 'apt-get install x'
        for occurrences, allowances, expected in ((2, 1, 12), (2, 2, 0), (1, 2, 2), (1, 1, 0)):
            with self.subTest(occurrences=occurrences, allowances=allowances):
                self.workflow('gate.yml', '|\n' + ''.join('          ' + line + '\n' for _ in range(occurrences)))
                result = self.invoke(setup=[(HEAD, line)] * allowances)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected == 0:
                    self.assertEqual(result.stdout.count(b'setup line allowance used'), allowances)
                if expected == 12:
                    self.assertIn(b'unsupported command', result.stderr)
        self.workflow('gate.yml', line)
        path = self.path / 'record.gate.yml'
        path.write_text(path.read_text() + '  other:\n    steps:\n      - run: ' + line + '\n')
        self.assertEqual(self.invoke(setup=[(HEAD, line)]).returncode, 12)
        self.assertEqual(self.invoke(setup=[(HEAD, line)] * 2).returncode, 0)
        config.write_text(config.read_text().replace('gate_files = ["ci/gate.yml"]', 'gate_files = ["ci/gate.yml", "ci/second.yml"]'))
        self.workflow('gate.yml', line)
        self.workflow('second.yml', line)
        self.assertEqual(self.invoke(setup=[(HEAD, line)]).returncode, 12)
        self.assertEqual(self.invoke(setup=[(HEAD, line)] * 2).returncode, 0)

    def test_refusal_precedes_unused_allowance(self):
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text() + 'grammar_setup_installers = ["apt-get"]\n')
        line = "apt-get install x"
        self.workflow("gate.yml", "|\n          curl x | sh\n          " + line)
        for allowance in (line, "apt-get install other"):
            result = self.invoke(setup=[(HEAD, allowance)])
            self.assertEqual(result.returncode, 12, result.stderr)
            self.assertIn(b"shell syntax", result.stderr)
            self.assertFalse((self.path / "record").exists())
        self.workflow("gate.yml", "python3 ci/check.py")
        self.assertEqual(self.invoke(setup=[(HEAD, line)]).returncode, 2)
        self.assertFalse((self.path / "record").exists())

    def test_unsupported_installer_is_config_error(self):
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text() + 'grammar_setup_installers = ["python3"]\n')
        self.workflow("gate.yml", "python3 install evil")
        self.assert_usage_guard_refuses(["12", HEAD, "--allow-setup-line", HEAD, "python3 install evil"])

    def test_setup_allowance_limit(self):
        self.enable_gate()
        config = self.path / 'config.toml'
        config.write_text(config.read_text().replace('grammar_max_lines = 10', 'grammar_max_lines = 20'))
        config.write_text(config.read_text() + 'grammar_setup_installers = ["apt-get"]\n')
        lines = [f'apt-get install package{i}' for i in range(9)]
        self.workflow('gate.yml', '|\n' + ''.join('          ' + line + '\n' for line in lines[:8]))
        result = self.invoke(setup=[(HEAD, line) for line in lines[:8]])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count(b'setup line allowance used'), 8)
        (self.path / 'record.calls').unlink()
        self.assert_usage_guard_refuses(['12', HEAD] + [item for line in lines for item in ('--allow-setup-line', HEAD, line)])

    def test_setup_attestation(self):
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text() + 'grammar_setup_installers = ["apt-get"]\n')
        line = "sudo apt-get install -y python3"
        self.workflow("gate.yml", line)
        result = self.invoke(setup=[(HEAD, line)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"setup line allowance used", result.stdout)
        (self.path / "record").unlink()
        result = self.invoke()
        self.assertEqual(result.returncode, 12)
        self.assertIn(b"unsupported command", result.stderr)
        self.assertFalse((self.path / "record").exists())
        for setup in ([(HEAD, "apt-get update")], [(HEAD, line + " ")], [("b" * 40, line)],
                      [(HEAD, "apt-get install -o x")], [(HEAD, line)] * 9):
            result = self.invoke(setup=setup)
            expected = 12 if setup == [(HEAD, "apt-get update")] else 2
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertFalse((self.path / "record").exists())
        self.workflow("gate.yml", "|\n          " + line + "\n          bad")
        self.assertEqual(self.invoke(setup=[(HEAD, line)]).returncode, 12)
        self.workflow("gate.yml", "|\n          " + line + " ")
        self.assertNotEqual(self.invoke(setup=[(HEAD, line)]).returncode, 0)
        self.workflow("gate.yml", line)
        raw = json.dumps({"head": HEAD, "changes": [{"status": "modified", "path": "ci/gate.yml"}]})
        self.assertEqual(self.invoke("raw", raw=raw, raw_command="changed", allowance=HEAD,
                                     setup=[(HEAD, line)]).returncode, 0)
        config.write_text(config.read_text().replace('["apt-get"]', '[]'))
        self.assertEqual(self.invoke(setup=[(HEAD, line)]).returncode, 2)

    def test_gatefiles_off_and_order(self):
        self.assertEqual(self.invoke().returncode, 0)
        self.assertNotIn("gatefiles", (self.path / "record.calls").read_text())
        (self.path / "record.calls").unlink()
        self.enable_gate()
        self.assertEqual(self.invoke().returncode, 0)
        self.assertEqual(json.loads((self.path / "record").read_text()),
                         ["example/project", "12", "merge", "squash", HEAD])
        self.assertEqual((self.path / "record.calls").read_text().splitlines(),
                         ["status", "head", "changed", "gatefiles", "gatefiles", "merge"])

    def test_script_reads_are_pinned_ordered_and_deduplicated(self):
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text().replace('["ci/gate.yml"]', '["ci/gate.yml", "ci/second.yml"]'))
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        calls = [json.loads(line) for line in (self.path / "record.args").read_text().splitlines()]
        self.assertEqual([c[2:] for c in calls], [["status", HEAD], ["head"], ["changed", HEAD],
            ["gatefiles", "ci/gate.yml", HEAD], ["gatefiles", "ci/second.yml", HEAD],
            ["gatefiles", "ci/check.py", HEAD], ["merge", "squash", HEAD]])
        self.assertNotIn(b"SCRIPT_CONTENT_SECRET", result.stdout + result.stderr)

    def test_script_read_refusals(self):
        self.enable_gate()
        good = {"head": HEAD, "path": "ci/check.py", "content": "ok"}
        answers = [{**good, "head": "b" * 40}, {**good, "path": "ci/other.py"},
                   {**good, "extra": 1}, {**good, "content": 1},
                   {**good, "content": "a\x00b"}, {**good, "content": "x" * 1025},
                   {**good, "content": "x\n" * 11}]
        raw_answers = [json.dumps(x) for x in answers] + [
            '{"head":"' + HEAD + '","head":"' + HEAD + '","path":"ci/check.py","content":"ok"}']
        for mode, raw in [("script_failure", None)] + [("script_raw", x) for x in raw_answers]:
            with self.subTest(mode=mode, raw=raw):
                (self.path / "record").unlink(missing_ok=True)
                result = self.invoke(mode, raw=raw)
                self.assertEqual((result.returncode, result.stderr), (10, b"needs a human\n"))
                self.assertFalse((self.path / "record").exists())

    def test_too_many_scripts_across_workflows(self):
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text().replace('["ci/gate.yml"]', '["ci/gate.yml", "ci/second.yml"]').replace('grammar_max_lines = 10', 'grammar_max_lines = 100'))
        for name, indices in (("gate.yml", range(9)), ("second.yml", range(9, 17))):
            self.workflow(name, "|\n" + "".join(f"          python3 ci/s{i}.py\n" for i in indices))
        result = self.invoke()
        self.assertEqual(result.returncode, 12)
        self.assertIn(b"unsupported command", result.stderr)
        calls = [json.loads(line) for line in (self.path / "record.args").read_text().splitlines()]
        self.assertEqual([c[3] for c in calls if c[2] == "gatefiles"], ["ci/gate.yml", "ci/second.yml"])
        self.assertFalse((self.path / "record").exists())

    def test_grammar_refusals_and_no_leaks(self):
        self.enable_gate()
        marker = "SECRET_MARKER"
        cases = {
            "workflow shape": ("python3 ci/check.py", marker + ": bad\n"),
            "expression": ("python3 ci/check.py", "# ${{ " + marker + " }}\n"),
            "shell syntax": ("python3 ci/check.py;" + marker, ""),
            "unsupported command": ("unknown ci/check.py " + marker, ""),
            "unprotected script": ("python3 elsewhere/check.py " + marker, ""),
        }
        for klass, (command, prefix) in cases.items():
            with self.subTest(klass=klass):
                self.workflow("gate.yml", command, prefix)
                (self.path / "record").unlink(missing_ok=True)
                result = self.invoke()
                self.assertEqual(result.returncode, 12)
                self.assertEqual(result.stderr, f"gate workflow refused: {klass}; needs a human\n".encode())
                self.assertNotIn(marker.encode(), result.stdout + result.stderr)
                self.assertFalse((self.path / "record").exists())

    def test_grammar_second_file_and_allowance(self):
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text().replace('["ci/gate.yml"]', '["ci/gate.yml", "ci/second.yml"]'))
        self.workflow("second.yml", "python3 elsewhere/check.py")
        result = self.invoke()
        self.assertEqual(result.returncode, 12)
        self.assertFalse((self.path / "record").exists())
        self.assertEqual((self.path / "record.calls").read_text().splitlines(),
                         ["status", "head", "changed", "gatefiles", "gatefiles"])
        raw = json.dumps({"head": HEAD, "changes": [{"status": "modified", "path": "ci/gate.yml"}]})
        result = self.invoke("raw", raw=raw, raw_command="changed", allowance=HEAD)
        self.assertEqual(result.returncode, 12)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"gate workflow refused: unprotected script; needs a human\n")
        self.assertFalse((self.path / "record").exists())

    def test_grammar_exception_refuses(self):
        self.enable_gate()
        spec = importlib.util.spec_from_file_location("merge_watch", ROOT / "scripts/merge_watch.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        responses = [{"head": HEAD, "checks": {"CI green": "green"}, "unresolved_threads": 0},
                     {"head": HEAD}, {"head": HEAD, "changes": []},
                     {"head": HEAD, "path": "ci/gate.yml", "content": "valid"}]
        with mock.patch.object(module.config, "read", return_value={"merge_watch": {
            "gate": "CI green", "method": "squash", "forge_cli": "fake", "required_checks": ["CI green"],
            "wait_seconds": 10, "threads": "refuse", "protect_paths": ["ci/"], "gate_files": ["ci/gate.yml"],
            "grammar_interpreters": ["python3"], "grammar_flags": [], "grammar_max_bytes": 1024,
            "grammar_max_lines": 10}, "tracker": {"repository": "example/project"}}), \
             mock.patch.object(module, "call", side_effect=responses) as call, \
             mock.patch.object(module.gate_grammar, "scan_workflow", side_effect=RuntimeError("secret")), \
             mock.patch.object(module.sys, "argv", ["watch", "12", HEAD]), self.assertRaises(module.Stop) as caught:
            module.run()
        self.assertEqual((caught.exception.code, caught.exception.message),
                         (12, "gate workflow refused: workflow shape; needs a human"))
        self.assertEqual(call.call_count, 4)

    def test_grammar_keyboard_interrupt_becomes_stop(self):
        self.enable_gate()
        spec = importlib.util.spec_from_file_location("merge_watch_grammar_interrupt", ROOT / "scripts/merge_watch.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        watch = {"gate": "CI green", "method": "squash", "forge_cli": "fake", "required_checks": ["CI green"],
                 "wait_seconds": 10, "threads": "refuse", "protect_paths": ["ci/"], "gate_files": ["ci/gate.yml"],
                 "grammar_interpreters": ["python3"], "grammar_flags": [], "grammar_max_bytes": 1024,
                 "grammar_max_lines": 10}
        responses = [{"head": HEAD, "checks": {"CI green": "green"}, "unresolved_threads": 0},
                     {"head": HEAD}, {"head": HEAD, "changes": []},
                     {"head": HEAD, "path": "ci/gate.yml", "content": "valid"}]
        with mock.patch.object(module.config, "read", return_value={"merge_watch": watch, "tracker": {"repository": "example/project"}}), \
             mock.patch.object(module, "call", side_effect=responses), \
             mock.patch.object(module.gate_grammar, "scan_workflow", side_effect=KeyboardInterrupt("canary")), \
             mock.patch.object(module.sys, "argv", ["watch", "12", HEAD]), self.assertRaises(module.Stop) as caught:
            module.run()
        self.assertEqual((caught.exception.code, caught.exception.message), (10, "needs a human"))

    def test_gatefiles_refusals(self):
        self.enable_gate()
        good = {"head": HEAD, "path": "ci/gate.yml", "content": "ok"}
        answers = [
            {**good, "head": "b" * 40},
            *[{**good, "path": path} for path in ("other", "CI/gate.yml", "./ci/gate.yml", "ci/gate.yml/")],
            *[{**good, "content": content} for content in (1, "a\x00b", "é" * 513, "a\n" * 11, "\ud800")],
            {**good, "extra": 1},
            *[{k: v for k, v in good.items() if k != field} for field in good],
        ]
        raw_answers = [json.dumps(answer) for answer in answers] + [
            '{"head":"' + HEAD + '","head":"' + HEAD + '","path":"ci/gate.yml","content":"ok"}',
            '{"head":"' + HEAD + '","path":"ci/gate.yml","content":"x","content":"y"}',
            '{"head":"' + HEAD + '","path":"ci/gate.yml","content":"ok","extra":NaN}',
            ' ' * 65536,
        ]
        for raw in raw_answers:
            with self.subTest(raw=raw[:100]):
                (self.path / "record").unlink(missing_ok=True)
                result = self.invoke("raw", raw=raw, raw_command="gatefiles")
                self.assertEqual((result.returncode, result.stderr), (10, b"needs a human\n"))
                self.assertFalse((self.path / "record").exists())
        for mode in ("gate_invalid_utf8", "gate_failure", "gate_timeout"):
            with self.subTest(mode=mode):
                (self.path / "record").unlink(missing_ok=True)
                result = self.invoke(mode)
                self.assertEqual((result.returncode, result.stderr), (10, b"needs a human\n"))
                self.assertFalse((self.path / "record").exists())

    def test_gatefiles_two_files_and_second_failure(self):
        self.enable_gate()
        config = self.path / "config.toml"
        config.write_text(config.read_text().replace('["ci/gate.yml"]', '["ci/gate.yml", "ci/second.yml"]'))
        self.assertEqual(self.invoke().returncode, 0)
        calls = [json.loads(line) for line in (self.path / "record.args").read_text().splitlines()]
        self.assertEqual(calls[3:5], [["example/project", "12", "gatefiles", path, HEAD]
                                      for path in ("ci/gate.yml", "ci/second.yml")])
        (self.path / "record").unlink()
        self.assertEqual(self.invoke("second_failure").returncode, 10)
        self.assertFalse((self.path / "record").exists())

    def test_gate_path_validated_before_adapter(self):
        spec = importlib.util.spec_from_file_location("merge_watch", ROOT / "scripts/merge_watch.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        watch = {"gate": "CI green", "method": "squash", "forge_cli": "fake", "required_checks": ["CI green"],
                 "wait_seconds": 10, "threads": "refuse", "protect_paths": [], "gate_files": ["../bad"]}
        responses = [{"head": HEAD, "checks": {"CI green": "green"}, "unresolved_threads": 0}, {"head": HEAD}]
        with mock.patch.object(module.config, "read", return_value={"merge_watch": watch, "tracker": {"repository": "example/project"}}), mock.patch.object(module, "call", side_effect=responses) as call, mock.patch.object(module.sys, "argv", ["watch", "12", HEAD]), self.assertRaises(module.Stop) as caught:
            module.run()
        self.assertEqual(caught.exception.code, 10)
        self.assertEqual(call.call_count, 2)

    def test_script_directory_protection(self):
        path = self.path / "config.toml"
        base = path.read_text()
        for script, entries, expected in (
            ("scripts/check.py", '["ci/gate.yml", "scripts/check.py"]', 12),
            ("scripts/check.py", '["ci/gate.yml", "scripts", "scripts/check.py"]', 12),
            ("scripts/check.py", '["ci/gate.yml", "scripts/"]', 0),
            ("ci/lint/check.sh", '["ci/"]', 0),
            ("ci/lint/check.sh", '["ci/gate.yml", "ci/lint/check.sh", "ci/other/"]', 12),
            ("check.py", '["ci/", "check.py"]', 12),
            ("check.py", '["./"]', 0),
        ):
            with self.subTest(script=script, entries=entries):
                path.write_text(base + f'protect_paths = {entries}\ngate_files = ["ci/gate.yml"]\n')
                self.workflow("gate.yml", "python3 " + script)
                (self.path / ("record." + Path(script).name)).write_text("pass")
                record = self.path / "record"
                record.unlink(missing_ok=True)
                result = self.invoke()
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual(record.exists(), expected == 0)
                if expected:
                    self.assertIn(b"unprotected script", result.stderr + result.stdout)

    def test_protected_paths(self):
        path = self.path / "config.toml"
        path.write_text(path.read_text() + 'protect_paths = ["ci/gate.yml", "scripts/"]\n')
        cases = [
            ({"status": "modified", "path": "ci/gate.yml"}, 11),
            ({"status": "added", "path": "scripts/run.py"}, 11),
            ({"status": "modified", "path": "scripts"}, 11),
            ({"status": "renamed", "path": "disabled", "previous_path": "scripts"}, 11),
            ({"status": "deleted", "path": "ci/gate.yml"}, 11),
            ({"status": "renamed", "path": "other", "previous_path": "ci/gate.yml"}, 11),
            ({"status": "renamed", "path": "ci/gate.yml", "previous_path": "other"}, 11),
            ({"status": "renamed", "path": "other", "previous_path": "scripts/run.py"}, 11),
            ({"status": "copied", "path": "other", "previous_path": "ci/gate.yml"}, 11),
            ({"status": "modified", "path": "config.toml"}, 11),
            ({"status": "modified", "path": "scripts/merge_watch.py"}, 11),
            ({"status": "modified", "path": "ci/./gate.yml"}, 11),
            ({"status": "modified", "path": "CI/gate.yml"}, 0),
            ({"status": "modified", "path": "scripts-other/run.py"}, 0),
        ]
        for change, expected in cases:
            with self.subTest(change=change):
                record = self.path / "record"
                record.unlink(missing_ok=True)
                raw = json.dumps({"head": HEAD, "changes": [change]})
                result = self.invoke("raw", raw=raw, raw_command="changed")
                self.assertEqual(result.returncode, expected)
                self.assertEqual(record.exists(), expected == 0)
        raw = json.dumps({"head": HEAD, "changes": [cases[0][0]]})
        result = self.invoke("raw", raw=raw, raw_command="changed", allowance=HEAD)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"gate change allowance used", result.stdout)
        self.assertEqual(self.invoke("raw", raw=raw, raw_command="changed", allowance="b" * 40).returncode, 2)

    def test_directory_script_operand(self):
        self.enable_gate()
        path = self.path / "config.toml"
        original = path.read_text()
        for entries in ('["ci/", "scripts/"]', '["ci/", "scripts/", "./"]'):
            with self.subTest(entries=entries):
                path.write_text(original.replace('["ci/"]', entries))
                self.workflow("gate.yml", "python3 scripts")
                (self.path / "record.scripts").write_text("pass")
                (self.path / "record").unlink(missing_ok=True)
                result = self.invoke()
                self.assertEqual(result.returncode, 12)
                self.assertIn(b"unprotected script", result.stderr)
                self.assertFalse((self.path / "record").exists())
                self.workflow("gate.yml", "python3 scripts/check.py")
                self.assertEqual(self.invoke().returncode, 0)

    def test_checkout_root_cannot_shadow_imports(self):
        self.enable_gate()
        self.workflow("gate.yml", "python3 -c bad")
        shutil.copytree(ROOT / "scripts", self.path / "scripts")
        shutil.copytree(ROOT / "shit", self.path / "shit")
        for name in ("gate_grammar", "gate_yaml", "json"):
            (self.path / (name + ".py")).write_text('print("SHADOW_MARKER_' + name + '")\nraise SystemExit(0)\n')
        (self.path / "bin").mkdir()
        shutil.copy(self.path / "fake-forge", self.path / "bin/fake-forge")
        env = os.environ.copy()
        env.update(PATH=str(self.path / "bin") + os.pathsep + env["PATH"], RECORD=str(self.path / "record"))
        result = subprocess.run(["python3", str(self.path / "scripts/merge_watch.py"), "12", HEAD],
                                cwd=self.path, env=env, capture_output=True, timeout=5, check=False)
        self.assertEqual(result.returncode, 12, result.stderr)
        self.assertNotIn(b"SHADOW_MARKER", result.stdout + result.stderr)
        self.assertFalse((self.path / "record").exists())
        launcher = ("import json, runpy, sys; sys.path.insert(0, sys.argv[1]); "
                    "sys.argv = sys.argv[2:]; runpy.run_path(sys.argv[0], run_name='__main__')")
        result = subprocess.run(["python3", "-I", "-c", launcher, str(self.path),
                                 str(self.path / "scripts/merge_watch.py"), "12", HEAD],
                                cwd=self.path, env=env, capture_output=True, timeout=5, check=False)
        self.assertEqual(result.returncode, 12, result.stderr)
        self.assertNotIn(b"SHADOW_MARKER", result.stdout + result.stderr)

    def test_builtin_baseline(self):
        path = self.path / "config.toml"
        path.write_text(path.read_text() + 'protect_paths = ["ci/gate.yml"]\n')
        for name in ("config.toml", "scripts/merge_watch.py", "scripts/gate_grammar.py",
                     "scripts/gate_yaml.py", "scripts/gh_adapter.py"):
            with self.subTest(name=name):
                raw = json.dumps({"head": HEAD, "changes": [{"status": "modified", "path": name}]})
                self.assertEqual(self.invoke("raw", raw=raw, raw_command="changed").returncode, 11)

    def test_protection_off_skips_changed(self):
        self.assertEqual(self.invoke("raw", raw="invalid", raw_command="changed").returncode, 0)

    def test_invalid_changed_answers(self):
        path = self.path / "config.toml"
        path.write_text(path.read_text() + 'protect_paths = ["ci/gate.yml"]\n')
        good = {"status": "modified", "path": "x"}
        answers = ['{}', json.dumps({"head": HEAD, "paths": []}),
                   json.dumps({"head": HEAD, "changes": 1}),
                   json.dumps({"head": "bad", "changes": []}),
                   json.dumps({"head": HEAD, "changes": [], "extra": 1}),
                   '{"head":"' + HEAD + '","changes":[],"changes":[]}',
                   '{"head":"' + HEAD + '","changes":[{"status":"added","path":"x","path":"y"}]}',
                   json.dumps({"head": HEAD, "changes": [good] * 1001}),
                   json.dumps({"head": "b" * 40, "changes": []})]
        for head in (None, 1, True, [], {}):
            answers.append(json.dumps({"head": head, "changes": []}))
        changes = [None, 1, [], {}, {"status": "unknown", "path": "x"},
                   {"status": None, "path": "x"}, {"status": [], "path": "x"},
                   {"status": "modified"}, {"path": "x"}, {**good, "extra": 1}]
        for status in ("added", "modified", "deleted"):
            changes.append({"status": status, "path": "x", "previous_path": "y"})
        for status in ("renamed", "copied"):
            changes.extend([{"status": status, "path": "x"},
                            {"status": status, "path": "x", "previous_path": None},
                            {"status": status, "path": "x", "previous_path": "y", "extra": 1}])
        for bad in (None, 1, "", "/a", "a//b", "a/../b", "a/", "é", "a\x00b", "x" * 301):
            changes.extend([{**good, "path": bad}, {"status": "renamed", "path": "x", "previous_path": bad}])
        answers.extend(json.dumps({"head": HEAD, "changes": [change]}) for change in changes)
        for raw in answers:
            with self.subTest(raw=raw[:100]):
                result = self.invoke("raw", raw=raw, raw_command="changed")
                self.assertEqual(result.returncode, 10)
                self.assertEqual(result.stderr, b"needs a human\n")
                self.assertFalse((self.path / "record").exists())

    def test_adapter_receives_only_allowed_environment(self):
        self.assertEqual(self.invoke().returncode, 0)
        names = json.loads((self.path / "record.env").read_text())
        self.assertIn("LISTED_TOKEN", names)
        self.assertNotIn("UNLISTED_TOKEN", names)

    def test_green_pins_merge(self):
        self.assertEqual(self.invoke().returncode, 0)
        self.assertEqual(json.loads((self.path / "record").read_text()), ["example/project", "12", "merge", "squash", HEAD])

    def test_success_kills_same_group_child(self):
        self.assertEqual(self.invoke("success_child").returncode, 0)
        time.sleep(2.1)
        self.assertFalse((self.path / "record.child").exists())

    def invoke_instrumented(self, instrumentation, mode="green", raw=None):
        launcher = """import json, os, runpy, subprocess, sys, time
mode = sys.argv.pop(1)
script = sys.argv[1]
sys.argv = sys.argv[1:]
real_loads = json.loads
state = [0, False]
def loads(*args, **kwargs):
    if mode == 'exception':
        raise RuntimeError('CANARY_UNEXPECTED_FAILURE')
    result = real_loads(*args, **kwargs)
    state[1] = True
    return result
def clock():
    state[0] += 1
    if mode == 'before' and state[0] > 1:
        return 2
    if mode == 'pending' and state[1]:
        return 2
    return 0
json.loads = loads
if mode == 'before':
    real_popen = subprocess.Popen
    def popen(*args, **kwargs):
        open(os.environ['RECORD'] + '.started', 'w').close()
        return real_popen(*args, **kwargs)
    subprocess.Popen = popen
if mode == 'surrogate':
    def trace(frame, event, arg):
        if event == 'exception' and arg[0] is UnboundLocalError and frame.f_code.co_filename.endswith('merge_watch.py'):
            open(os.environ['RECORD'] + '.unexpected', 'w').close()
        return trace
    sys.settrace(trace)
if mode in ('before', 'pending'):
    time.monotonic = clock
runpy.run_path(script, run_name='__main__')
"""
        env = os.environ.copy()
        env.update(PATH=str(self.path) + os.pathsep + env["PATH"], FAKE_MODE=mode,
                   RECORD=str(self.path / "record"))
        if raw is not None:
            env.update(RAW_STATUS=raw, RAW_COMMAND="gatefiles")
        return subprocess.run(["python3", "-c", launcher, instrumentation,
                               str(ROOT / "scripts/merge_watch.py"), "12", HEAD],
                              cwd=self.path, env=env, capture_output=True, timeout=5, check=False)

    def assert_refusal(self, result, code, message, calls):
        self.assertEqual((result.returncode, result.stdout, result.stderr), (code, b"", message + b"\n"))
        path = self.path / "record.calls"
        observed = path.read_text().splitlines() if path.exists() else []
        self.assertEqual(observed, calls)
        self.assertEqual(observed.count("merge"), 0)

    def test_call_exception_handler_at_status_and_merge(self):
        # Observe the Stop at its origin: caller validation otherwise masks a swallowed error.
        launcher = """import json, os, runpy, subprocess, sys
kind, target, script = sys.argv[1:4]
sys.argv = [script, '12', 'a' * 40]
real_popen, real_loads, real_killpg = subprocess.Popen, json.loads, os.killpg
current = ['']
def popen(argv, *args, **kwargs):
    current[0] = argv[3]
    process = real_popen(argv, *args, **kwargs)
    if kind == 'wait' and current[0] == target:
        real_wait = process.wait
        def wait(*args, **kwargs):
            real_wait(*args, **kwargs)
            raise subprocess.SubprocessError('CANARY')
        process.wait = wait
    return process
def loads(data, *args, **kwargs):
    if current[0] == target:
        data = {'json': b'CANARY{', 'utf8': bytes([255]),
                'recursion': b'[' * 1200 + b'0' + b']' * 1200}.get(kind, data)
    return real_loads(data, *args, **kwargs)
def killpg(pid, sig):
    real_killpg(pid, sig)
    if kind == 'oserror' and current[0] == target:
        raise OSError('CANARY')
def trace(frame, event, arg):
    if (event == 'exception' and frame.f_code.co_name == 'call'
            and frame.f_code.co_filename == script and arg[0].__name__ == 'Stop'):
        open(os.environ['RECORD'] + '.handler', 'w').close()
    return trace
subprocess.Popen, json.loads, os.killpg = popen, loads, killpg
sys.settrace(trace)
runpy.run_path(script, run_name='__main__')
"""
        for target in ("status", "merge"):
            for kind in ("json", "utf8", "recursion", "oserror", "wait"):
                with self.subTest(target=target, kind=kind):
                    for suffix in ("", ".calls", ".handler"):
                        (self.path / ("record" + suffix)).unlink(missing_ok=True)
                    env = os.environ.copy()
                    env.update(PATH=str(self.path) + os.pathsep + env["PATH"],
                               RECORD=str(self.path / "record"))
                    result = subprocess.run(
                        ["python3", "-c", launcher, kind, target, str(ROOT / "scripts/merge_watch.py")],
                        cwd=self.path, env=env, capture_output=True, timeout=5, check=False)
                    code = 13 if target == "merge" else 10
                    message = (b"merge outcome unknown; check the forge, do not replay; needs a human\n"
                               if target == "merge" else b"needs a human\n")
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (code, b"", message))
                    self.assertNotIn(b"CANARY", result.stdout + result.stderr)
                    self.assertNotIn(b"Traceback", result.stdout + result.stderr)
                    calls = (self.path / "record.calls").read_text().splitlines()
                    self.assertEqual(calls.count("merge"), int(target == "merge"))
                    if kind != "recursion":
                        self.assertTrue((self.path / "record.handler").exists())

    def test_deadline_expires_before_first_forge_call(self):
        self.assert_refusal(self.invoke_instrumented("before"), 5, b"timed out", [])
        self.assertFalse((self.path / "record.started").exists())

    def test_deadline_expires_after_pending_status(self):
        self.assert_refusal(self.invoke_instrumented("pending", "pending"), 5, b"timed out", ["status"])

    def test_gate_content_with_lone_surrogate_is_refused(self):
        self.enable_gate()
        raw = json.dumps({"head": HEAD, "path": "ci/gate.yml", "content": "\ud800"})
        self.assert_refusal(self.invoke_instrumented("surrogate", "raw", raw),
                            10, b"needs a human", ["status", "head", "changed", "gatefiles"])
        self.assertFalse((self.path / "record.unexpected").exists())

    def test_unexpected_exception_is_sanitized(self):
        result = self.invoke_instrumented("exception")
        self.assert_refusal(result, 10, b"needs a human", ["status"])
        self.assertNotIn(b"CANARY_UNEXPECTED_FAILURE", result.stdout + result.stderr)
        self.assertNotIn(b"Traceback", result.stdout + result.stderr)

    def test_stop_keeps_its_exit_code_before_catch_all(self):
        self.assert_refusal(self.invoke("red"), 1, b"check failed", ["status"])

    def test_pending_is_reread_before_merge(self):
        path = self.path / "config.toml"
        path.write_text(path.read_text().replace("wait_seconds = 1", "wait_seconds = 4"))
        self.assertEqual(self.invoke("pending").returncode, 0)
        self.assertEqual((self.path / "record.count").read_text(), "2")
        self.assertTrue((self.path / "record").exists())

    def test_check_names_are_exact(self):
        for name in ("CI green extra", "CI  green", "CI green!"):
            raw = json.dumps({"head": HEAD, "checks": {name: "green"}, "unresolved_threads": 0})
            with self.subTest(name=name):
                self.assertEqual(self.invoke("raw", raw=raw).returncode, 10)

    def test_malformed_head_and_merge_answers(self):
        for command, answers in (("head", ('{}', '{"head": 1}', '{"head": "' + HEAD + '", "extra": 1}')),
                                 ("merge", ('{}', '{"merged": 1}', '{"merged": true, "extra": 1}'))):
            for raw in answers:
                with self.subTest(command=command, raw=raw):
                    self.assertEqual(self.invoke("raw", raw=raw, raw_command=command).returncode, 13 if command == "merge" else 10)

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

    def test_json_and_state_validation(self):
        valid = {"head": HEAD, "checks": {"CI green": "green"}, "unresolved_threads": 0}
        invalid = [
            '{"head":"' + HEAD + '","checks":{"CI green":"red","CI green":"green"},"unresolved_threads":0}',
            '{"head":"' + HEAD + '","head":"' + HEAD + '","checks":{"CI green":"green"},"unresolved_threads":0}',
            '', ' ' * 65536, json.dumps({**valid, "extra": 1}),
        ]
        for field in valid:
            invalid.append(json.dumps({k: v for k, v in valid.items() if k != field}))
            for value in (None, True, 1.5, float("nan"), float("inf"), -float("inf")):
                invalid.append(json.dumps({**valid, field: value}))
        invalid += [json.dumps({**valid, "head": HEAD.upper()}),
                    json.dumps({**valid, "checks": {"CI green": "Green"}}),
                    json.dumps({**valid, "checks": {"ci green": "green"}})]
        for raw in invalid:
            with self.subTest(raw=raw[:100]):
                self.assertEqual(self.invoke("raw", raw=raw).returncode, 10)

    def test_first_status_head_moved(self):
        raw = json.dumps({"head": "b" * 40, "checks": {"CI green": "green"}, "unresolved_threads": 0})
        self.assertEqual(self.invoke("raw", raw=raw).returncode, 4)
        self.assertFalse((self.path / "record").exists())

    def test_threads_limit_and_ignore(self):
        config = self.path / "config.toml"
        raw = json.dumps({"head": HEAD, "checks": {"CI green": "green"}, "unresolved_threads": 100001})
        self.assertEqual(self.invoke("raw", raw=raw).returncode, 10)
        config.write_text(config.read_text() + 'threads = "ignore"\n')
        self.assertEqual(self.invoke("raw", raw=raw).returncode, 10)
        self.assertEqual(self.invoke("thread").returncode, 0)

    def test_multiple_checks(self):
        config = self.path / "config.toml"
        config.write_text(config.read_text().replace('["CI green"]', '["CI green", "security", "tests"]'))
        raw = json.dumps({"head": HEAD, "checks": {"CI green": "green", "security": "red", "tests": "green"}, "unresolved_threads": 0})
        self.assertEqual(self.invoke("raw", raw=raw).returncode, 1)

    def test_timeout_kills_descendants(self):
        self.assertEqual(self.invoke("descendant").returncode, 5)
        pid = int((self.path / "record.pid").read_text())
        time.sleep(1.3)
        self.assertFalse((self.path / "record").exists())
        stat = Path(f"/proc/{pid}/stat")
        if stat.exists():
            self.assertEqual(stat.read_text().split()[2], "Z")

    def test_deep_json_needs_human_without_traceback(self):
        result = self.invoke("raw", raw="[" * 1200 + "0" + "]" * 1200)
        self.assertEqual(result.returncode, 10)
        self.assertEqual(result.stderr, b"needs a human\n")

    def test_json_recursion_error_maps_to_needs_human(self):
        spec = importlib.util.spec_from_file_location("merge_watch", ROOT / "scripts/merge_watch.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        env = {**os.environ, "RECORD": str(self.path / "record")}
        with mock.patch.object(module.json, "loads", side_effect=RecursionError), self.assertRaises(module.Stop) as caught:
            module.call([str(self.path / "fake-forge"), "repo", "12", "status"], env, time.monotonic() + 1)
        self.assertEqual((caught.exception.code, caught.exception.message), (10, "needs a human"))

    def test_head_moves_after_status_before_merge(self):
        self.assertEqual(self.invoke("moves_after_status").returncode, 4)
        self.assertFalse((self.path / "record").exists())

    def test_sigkill_stops_adapter_ignoring_sigterm(self):
        result = self.invoke("ignore_term")
        self.assertEqual(result.returncode, 5)
        self.assertEqual(result.stderr, b"timed out\n")
        time.sleep(1.1)
        self.assertFalse((self.path / "record").exists())

    def test_escaped_session_can_survive_timeout_no_containment_guarantee(self):
        result = self.invoke("escaped")
        self.assertEqual(result.returncode, 5)
        time.sleep(1.1)
        self.assertEqual((self.path / "record").read_text(), "survived")

    def test_post_kill_reap_timeout_still_reports_timeout(self):
        spec = importlib.util.spec_from_file_location("merge_watch", ROOT / "scripts/merge_watch.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        process = mock.Mock(pid=123)
        process.wait.side_effect = subprocess.TimeoutExpired("fake", 1)
        with mock.patch.object(module.subprocess, "Popen", return_value=process), mock.patch.object(module.os, "killpg"), mock.patch.object(module.os, "waitid", return_value=None), mock.patch.object(module.time, "sleep"), self.assertRaises(module.Stop) as caught:
            module.call(["fake"], {}, time.monotonic() + 1)
        self.assertEqual((caught.exception.code, caught.exception.message), (5, "timed out"))
        self.assertEqual(process.wait.call_count, 1)

    # parse_constant is defense in depth: later type checks reject these values too.
    def test_nonfinite_constants_rejected_by_state_validation(self):
        raw = '{"head":"' + HEAD + '","checks":{"CI green":"green"},"unresolved_threads":NaN}'
        self.assertEqual(self.invoke("raw", raw=raw).returncode, 10)

    def test_atomic_merge_rejects_race(self):
        self.assertEqual(self.invoke("race").returncode, 13)
        self.assertEqual((self.path / "record.calls").read_text().splitlines().count("merge"), 1)
        self.assertFalse((self.path / "record").exists())

    def test_adapter_refuses_changed_forge_rules_at_merge(self):
        self.assertEqual(self.invoke("rules_changed").returncode, 13)
        self.assertEqual((self.path / "record.calls").read_text().splitlines().count("merge"), 1)
        self.assertFalse((self.path / "record").exists())

    def test_non_executable_adapter(self):
        (self.path / "fake-forge").chmod(0o644)
        result = self.invoke()
        self.assertEqual(result.returncode, 10)
        self.assertEqual(result.stderr, b"needs a human\n")

    def test_preexec_failure(self):
        spec = importlib.util.spec_from_file_location("merge_watch", ROOT / "scripts/merge_watch.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with mock.patch.object(module.subprocess, "Popen", side_effect=subprocess.SubprocessError("preexec failed")), self.assertRaises(module.Stop) as caught:
            module.call(["fake"], {}, time.monotonic() + 1)
        self.assertEqual((caught.exception.code, caught.exception.message), (10, "needs a human"))

    def test_invalid_config(self):
        path = self.path / "config.toml"
        original = path.read_text()
        changes = [('required_checks = ["CI green"]', 'required_checks = ["security"]'),
                   ('method = "squash"', 'method = "-merge"'),
                   ('repository = "example/project"', 'repository = "-bad/project"'),
                   ('repository = "example/project"', 'repository = "é/project"'),
                   ('gate = "CI green"', 'gate = "-bad"'),
                   ('gate = "CI green"', 'gate = "é"'),
                   ('required_checks = ["CI green"]', 'required_checks = ["CI green", "CI green"]'),
                   ('required_checks = ["CI green"]', 'required_checks = ["CI green", "-bad"]'),
                   ('required_checks = ["CI green"]', 'required_checks = ["CI green", "é"]'),
                   ('required_checks = ["CI green"]', 'required_checks = ["CI green", "bad\\u0000name"]'),
                   ('required_checks = ["CI green"]', 'required_checks = ["CI green", "bad\\u0001name"]')]
        for old, new in changes:
            with self.subTest(value=new):
                path.write_text(original.replace(old, new))
                self.assertEqual(self.invoke().returncode, 2)


if __name__ == "__main__":
    unittest.main()
