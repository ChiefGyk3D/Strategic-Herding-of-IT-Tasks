# SPDX-License-Identifier: MIT
"""Exercise the GitHub adapter through a fake gh executable."""
import base64
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEAD = 'a' * 40


class Adapter(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        fake = self.dir / 'gh'
        fake.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
p = Path(os.environ["HOME"])
with (p / "calls").open("a") as f: f.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]
if (p / "fail").exists(): sys.exit(1)
if args[:2] == ["pr", "merge"]: sys.exit(0)
if args[:2] == ["pr", "view"]: key = "head"
elif "graphql" in args: key = "threads2" if any(x.startswith("c=") for x in args) else "threads"
elif "/check-runs?" in args[1]: key = "checks"
elif "/files?" in args[1]: key = "files"
else: key = "contents"
sys.stdout.buffer.write((p / key).read_bytes())
''')
        fake.chmod(0o755)
        self.write('head', {'headRefOid': HEAD})
        self.write('checks', {'total_count': 1, 'check_runs': [self.check()]})
        self.write('threads', self.threads())
        self.write('threads2', self.threads())
        self.write('files', [])
        self.write('contents', {'type': 'file', 'encoding': 'base64', 'size': 2, 'content': 'b2s='})
        self.env = {'PATH': str(self.dir) + os.pathsep + os.environ['PATH'], 'HOME': str(self.dir)}

    def write(self, name, value):
        (self.dir / name).write_text(json.dumps(value))

    def check(self, conclusion='success', status='completed'):
        return {'name': 'gate / CI green', 'status': status, 'conclusion': conclusion}

    def threads(self, nodes=None, more=False, head=HEAD):
        return {'data': {'repository': {'pullRequest': {'headRefOid': head, 'reviewThreads': {'pageInfo': {'hasNextPage': more, 'endCursor': 'next'}, 'nodes': nodes or []}}}}}

    def invoke(self, *args):
        return subprocess.run(['python3', str(ROOT / 'scripts/gh_adapter.py'), *args], env=self.env, capture_output=True, timeout=10, check=False)

    def call(self, command, *args):
        return self.invoke('example/project', '12', command, *args)

    def answer(self, command, *args):
        result = self.call(command, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def refuses(self, command, *args):
        result = self.call(command, *args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, b'needs a human\n')

    def test_head_merge_and_invalid_arguments(self):
        self.assertEqual(self.answer('head'), {'head': HEAD})
        self.assertEqual(self.answer('merge', 'squash', HEAD), {'merged': True})
        calls = [json.loads(x) for x in (self.dir / 'calls').read_text().splitlines()]
        self.assertEqual(calls[-1], ['pr', 'merge', '12', '--repo', 'example/project', '--squash', '--match-head-commit', HEAD])
        (self.dir / 'calls').unlink()
        for args in [('bad', '12', 'head'), ('x/y', '01', 'head'), ('x/y', '1', 'status', 'bad'), ('x/y', '1', 'merge', 'bad', HEAD), ('x/y', '1', 'gatefiles', '../bad', HEAD)]:
            self.assertNotEqual(self.invoke(*args).returncode, 0)
        self.assertFalse((self.dir / 'calls').exists())
        (self.dir / 'fail').touch()
        self.refuses('merge', 'merge', HEAD)
        self.assertEqual(len((self.dir / 'calls').read_text().splitlines()), 1)

    def test_checks_and_threads(self):
        for conclusion in (None, 'cancelled', 'skipped', 'neutral', 'unknown'):
            self.write('checks', {'total_count': 2, 'check_runs': [self.check(), self.check(conclusion)]})
            self.assertEqual(self.answer('status', HEAD)['checks']['gate / CI green'], 'red')
        self.write('checks', {'total_count': 1, 'check_runs': [self.check()]})
        self.write('threads', self.threads([{'isResolved': False, 'isOutdated': True}], True))
        self.write('threads2', self.threads([{'isResolved': True, 'isOutdated': False}]))
        self.assertEqual(self.answer('status', HEAD)['unresolved_threads'], 1)
        self.write('threads2', self.threads(more=True))
        self.refuses('status', HEAD)
        self.write('threads', self.threads())
        self.write('checks', {'total_count': 2, 'check_runs': [self.check()]})
        self.refuses('status', HEAD)

    def test_changes(self):
        rows = [{'filename': 'new', 'status': status, 'previous_filename': 'old'} for status in ('renamed', 'copied', 'removed')]
        self.write('files', rows)
        changes = self.answer('changed', HEAD)['changes']
        self.assertEqual(changes, [{'status': 'renamed', 'path': 'new', 'previous_path': 'old'}, {'status': 'copied', 'path': 'new', 'previous_path': 'old'}, {'status': 'deleted', 'path': 'new'}])
        for row in ({'filename': 'x', 'status': 'renamed'}, {'filename': 'x', 'status': 'renamed', 'previous_filename': '../bad'}, {'filename': 'x', 'status': 'unchanged'}):
            self.write('files', [row])
            self.refuses('changed', HEAD)
        (self.dir / 'calls').unlink(missing_ok=True)
        self.write('files', [{'filename': 'x', 'status': 'added'}] * 100)
        self.refuses('changed', HEAD)
        self.assertEqual(len((self.dir / 'calls').read_text().splitlines()), 11)

    def test_gatefile_refusals(self):
        self.assertEqual(self.answer('gatefiles', 'ci/a', HEAD)['content'], 'ok')
        base = {'type': 'file', 'encoding': 'base64', 'size': 2, 'content': 'b2s='}
        for bad in ({'type': 'dir'}, {'type': 'symlink'}, {'type': 'submodule'}, {'content': 'b2s=!!!!'}, {'size': 262145}, {'size': 1, 'content': base64.b64encode(b'\xff').decode()}, {'size': 1, 'content': 'AA=='}):
            self.write('contents', {**base, **bad})
            self.refuses('gatefiles', 'ci/a', HEAD)

    def test_bad_output(self):
        for raw in (b'{', b' ', b' ' * 1048576, ('{"headRefOid":"' + HEAD + '","headRefOid":"' + HEAD + '"}').encode()):
            (self.dir / 'head').write_bytes(raw)
            self.refuses('head')

    def test_watcher_integration(self):
        adapter = self.dir / 'gh-adapter'
        adapter.symlink_to(ROOT / 'scripts/gh_adapter.py')
        # The installed adapter must be executable.
        if not os.access(adapter, os.X_OK):
            self.skipTest('adapter is not executable')
        config = '''schema_version = 1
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
forge_cli = "gh-adapter"
required_checks = ["gate / CI green", "CI green"]
wait_seconds = 5
'''
        # gate must itself be among required checks.
        (self.dir / 'config.toml').write_text(config.replace('gate = "CI green"', 'gate = "gate / CI green"').replace('["gate / CI green", "CI green"]', '["gate / CI green"]'))
        for conclusion, head, expected in [('success', HEAD, 0), ('failure', HEAD, 1), ('success', 'b' * 40, 4)]:
            self.write('checks', {'total_count': 1, 'check_runs': [self.check(conclusion)]})
            self.write('threads', self.threads(head=head))
            result = subprocess.run(['python3', str(ROOT / 'scripts/merge_watch.py'), '12', HEAD], cwd=self.dir, env=self.env, capture_output=True, timeout=10, check=False)
            self.assertEqual(result.returncode, expected, result.stderr)


if __name__ == '__main__':
    unittest.main()
