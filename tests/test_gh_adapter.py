# SPDX-License-Identifier: MIT
"""Exercise the GitHub adapter through a fake gh executable."""
import base64
import importlib.util
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
HEAD = 'a' * 40
BASE = 'b' * 40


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
config = Path(os.environ["GH_CONFIG_DIR"])
assert config.is_dir() and not list(config.iterdir()) and config != p / ".config/gh"
assert config.stat().st_mode & 0o777 == 0o700
assert all(os.environ.get(k) == "1" for k in ("GH_PROMPT_DISABLED", "GH_NO_UPDATE_NOTIFIER", "GH_NO_EXTENSION_UPDATE_NOTIFIER"))
with (p / "configs").open("a") as f: f.write(str(config) + "\\n")
if (p / "fail").exists(): sys.exit(1)
if args[:2] == ["pr", "merge"]: sys.exit(0)
if args[:2] == ["pr", "view"]:
    if args[-1] == "state,headRefOid,mergeCommit": key = "mergeview"
    elif args[-1] == "headRefOid,baseRefOid":
        n = len([x for x in (p / "calls").read_text().splitlines() if "headRefOid,baseRefOid" in x])
        key = "view2" if n > 1 and (p / "view2").exists() else "view"
    else: key = "head"
elif "graphql" in args:
    cursor = next((x[2:] for x in args if x.startswith("c=")), None)
    key = "threads_" + cursor if cursor and (p / ("threads_" + cursor)).exists() else "threads2" if cursor else "threads"
elif "/check-runs?" in args[1]:
    page = args[1].split("page=")[-1]
    key = "checks" + page if (p / ("checks" + page)).exists() else "checks"
elif "/compare/" in args[1]:
    page = args[1].split("page=")[-1]
    key = "files" + page if (p / ("files" + page)).exists() else "files"
else: key = "contents"
sys.stdout.buffer.write((p / key).read_bytes())
''')
        fake.chmod(0o755)
        self.write('head', {'headRefOid': HEAD})
        self.write('checks', {'total_count': 1, 'check_runs': [self.check()]})
        self.write('threads', self.threads())
        self.write('threads2', self.threads())
        self.write('view', {'headRefOid': HEAD, 'baseRefOid': BASE})
        self.write('mergeview', {'state': 'MERGED', 'headRefOid': HEAD, 'mergeCommit': {'oid': BASE}})
        self.write('files', {'status': 'ahead', 'total_commits': 1, 'files': []})
        self.write('contents', {'type': 'file', 'encoding': 'base64', 'size': 2, 'content': 'b2s='})
        self.env = {'PATH': str(self.dir) + os.pathsep + os.environ['PATH'], 'HOME': str(self.dir), 'GH_TOKEN': 'test'}

    def write(self, name, value):
        (self.dir / name).write_text(json.dumps(value))

    def check(self, conclusion='success', status='completed'):
        self.next_id = getattr(self, 'next_id', 0) + 1
        return {'id': self.next_id, 'name': 'gate / CI green', 'status': status, 'conclusion': conclusion}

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
        self.assertEqual(calls[-2], ['pr', 'merge', '12', '--repo', 'example/project', '--squash', '--match-head-commit', HEAD])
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
        (self.dir / 'calls').unlink(missing_ok=True)
        self.refuses('status', HEAD)
        calls = (self.dir / 'calls').read_text().splitlines()
        self.assertEqual(sum('graphql' in call for call in calls), 2)
        self.write('threads', self.threads())
        self.write('checks', {'total_count': 2, 'check_runs': [self.check()]})
        self.refuses('status', HEAD)

    def compare(self, rows, **extra):
        self.write('files', {'status': 'ahead', 'total_commits': 1, 'files': rows, **extra})

    def test_changes(self):
        rows = [{'filename': 'new', 'status': status, 'previous_filename': 'old'} for status in ('renamed', 'copied', 'removed')]
        self.compare(rows)
        changes = self.answer('changed', HEAD)['changes']
        self.assertEqual(changes, [{'status': 'renamed', 'path': 'new', 'previous_path': 'old'}, {'status': 'copied', 'path': 'new', 'previous_path': 'old'}, {'status': 'deleted', 'path': 'new'}])
        for row in ({'filename': 'x', 'status': 'renamed'}, {'filename': 'x', 'status': 'renamed', 'previous_filename': '../bad'}, {'filename': 'x', 'status': 'unchanged'}):
            self.compare([row])
            self.refuses('changed', HEAD)
        (self.dir / 'calls').unlink(missing_ok=True)


    def test_compare_binding_and_refusals(self):
        self.answer('changed', HEAD)
        calls = [json.loads(x) for x in (self.dir / 'calls').read_text().splitlines()]
        self.assertTrue(any(f'/compare/{BASE}...{HEAD}?' in ' '.join(call) for call in calls))
        self.assertFalse(any('/pulls/12/files' in ' '.join(call) for call in calls))
        for view in ({'headRefOid': BASE, 'baseRefOid': BASE}, {'headRefOid': HEAD, 'baseRefOid': 'bad'}):
            self.write('view', view)
            self.refuses('changed', HEAD)
        self.write('view', {'headRefOid': HEAD, 'baseRefOid': BASE})
        for view in ({'headRefOid': BASE, 'baseRefOid': BASE}, {'headRefOid': HEAD, 'baseRefOid': HEAD}):
            (self.dir / 'calls').unlink(missing_ok=True)
            self.write('view2', view)
            self.refuses('changed', HEAD)
        (self.dir / 'view2').unlink()
        for data in ({'total_commits': 251}, {'status': None}, {'files': None}):
            self.compare([], **data)
            self.refuses('changed', HEAD)
        for key in ('status', 'files'):
            data = {'status': 'ahead', 'total_commits': 1, 'files': []}
            del data[key]
            self.write('files', data)
            self.refuses('changed', HEAD)

    def test_check_pagination(self):
        first = [self.check() for _ in range(100)]
        last = self.check()
        self.write('checks', {'total_count': 101, 'check_runs': first})
        self.write('checks2', {'total_count': 101, 'check_runs': [last]})
        self.answer('status', HEAD)
        for second in ({'total_count': 102, 'check_runs': [last]}, {'total_count': 101, 'check_runs': [first[0], last]}, {'total_count': 101, 'check_runs': []}):
            self.write('checks2', second)
            self.refuses('status', HEAD)
        for value in (None, '1'):
            self.write('checks', {'total_count': 1, 'check_runs': [{**last, 'id': value}]})
            self.refuses('status', HEAD)
        self.write('checks', {'total_count': 1, 'check_runs': [{k: v for k, v in last.items() if k != 'id'}]})
        self.refuses('status', HEAD)

    def test_merge_verification(self):
        for data in ({'state': 'OPEN', 'mergeCommit': None}, {'state': 'MERGED', 'mergeCommit': None}):
            self.write('mergeview', data)
            self.refuses('merge', 'squash', HEAD)
        (self.dir / 'mergeview').unlink()
        self.refuses('merge', 'squash', HEAD)
        calls = [json.loads(x) for x in (self.dir / 'calls').read_text().splitlines()]
        self.assertEqual(sum(call[:2] == ['pr', 'merge'] for call in calls), 3)

    def test_merge_head_pin(self):
        self.assertEqual(self.answer('merge', 'squash', HEAD), {'merged': True})
        for head in (BASE, None, 123):
            self.write('mergeview', {'state': 'MERGED', 'headRefOid': head, 'mergeCommit': {'oid': BASE}})
            self.refuses('merge', 'squash', HEAD)
        self.write('mergeview', {'state': 'MERGED', 'mergeCommit': {'oid': BASE}})
        self.refuses('merge', 'squash', HEAD)

    def test_compare_boundaries_and_mapping(self):
        row = {'filename': 'x', 'status': 'added'}
        for count in (101, 299):
            self.compare([row] * count)
            self.assertEqual(len(self.answer('changed', HEAD)['changes']), count)
        for count in (300, 301):
            self.compare([row] * count)
            self.refuses('changed', HEAD)
        (self.dir / 'calls').unlink()
        for status in ('ahead', 'diverged', 'identical', 'behind'):
            self.compare([], status=status)
            self.answer('changed', HEAD)
        self.compare([], status='other')
        self.refuses('changed', HEAD)
        calls = [json.loads(x) for x in (self.dir / 'calls').read_text().splitlines()]
        compares = [x for x in calls if '/compare/' in ' '.join(x)]
        self.assertEqual(len(compares), 5)
        self.assertTrue(all(x == ['api', f'repos/example/project/compare/{BASE}...{HEAD}?per_page=100'] for x in compares))
        kinds = ('added', 'removed', 'modified', 'changed', 'renamed', 'copied')
        self.compare([{'filename': k, 'status': k, 'previous_filename': 'old'} for k in kinds])
        self.assertEqual(self.answer('changed', HEAD)['changes'], [
            {'status': 'added', 'path': 'added'}, {'status': 'deleted', 'path': 'removed'},
            {'status': 'modified', 'path': 'modified'}, {'status': 'modified', 'path': 'changed'},
            {'status': 'renamed', 'path': 'renamed', 'previous_path': 'old'},
            {'status': 'copied', 'path': 'copied', 'previous_path': 'old'}])

    def test_page_bounds(self):
        for page in range(1, 21):
            value = self.threads(more=page < 20)
            value['data']['repository']['pullRequest']['reviewThreads']['pageInfo']['endCursor'] = str(page)
            self.write('threads' if page == 1 else 'threads_' + str(page - 1), value)
        self.answer('status', HEAD)
        value = self.threads(more=True)
        value['data']['repository']['pullRequest']['reviewThreads']['pageInfo']['endCursor'] = '20'
        self.write('threads_19', value)
        self.write('threads_20', self.threads())
        self.refuses('status', HEAD)
        self.write('threads', self.threads())
        for total in (1000, 1001):
            for page in range(1, 12):
                rows = [self.check() for _ in range(min(100, max(0, total - (page - 1) * 100)))]
                self.write('checks' if page == 1 else 'checks' + str(page), {'total_count': total, 'check_runs': rows})
            if total == 1000:
                self.answer('status', HEAD)
            else:
                self.refuses('status', HEAD)

    def test_descendant_cleanup(self):
        spec = importlib.util.spec_from_file_location('gh_adapter', ROOT / 'scripts/gh_adapter.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fake = self.dir / 'gh'
        fake.write_text("#!/usr/bin/env python3\nimport os, signal, time\ndef stop(signum, frame):\n open(os.path.join(os.environ['HOME'], 'terminated'), 'w').write('term')\n os._exit(0)\nsignal.signal(signal.SIGTERM, stop)\nif os.fork() == 0:\n if os.path.exists(os.path.join(os.environ['HOME'], 'slow')): signal.signal(signal.SIGTERM, signal.SIG_IGN)\n time.sleep(2)\n open(os.path.join(os.environ['HOME'], 'marker'), 'w').write('alive')\n os._exit(0)\nprint('{}', flush=True)\nif os.path.exists(os.path.join(os.environ['HOME'], 'slow')): time.sleep(10)\n")
        with patch.dict(os.environ, self.env, clear=True):
            self.assertEqual(module.gh([]), {})
            (self.dir / 'slow').touch()
            with patch.object(module, 'TIMEOUT', 0.1), self.assertRaises(ValueError):
                module.gh([])
        self.assertTrue((self.dir / 'terminated').exists())
        time.sleep(2.1)
        self.assertFalse((self.dir / 'marker').exists())

    def test_credentials(self):
        self.env.pop('GH_TOKEN')
        self.refuses('head')
        self.assertFalse((self.dir / 'calls').exists())
        self.env.update(GH_TOKEN='a', GITHUB_TOKEN='b')
        self.refuses('head')
        self.assertFalse((self.dir / 'calls').exists())
        del self.env['GH_TOKEN']
        self.answer('head')
        for config in (self.dir / 'configs').read_text().splitlines():
            self.assertFalse(Path(config).exists())

    def test_gatefile_refusals(self):
        self.assertEqual(self.answer('gatefiles', 'ci/a', HEAD)['content'], 'ok')
        base = {'type': 'file', 'encoding': 'base64', 'size': 2, 'content': 'b2s='}
        large = b'x' * 262145
        self.write('contents', {'type': 'file', 'encoding': 'base64', 'size': len(large), 'content': base64.b64encode(large).decode()})
        self.refuses('gatefiles', 'ci/a', HEAD)
        spec = importlib.util.spec_from_file_location('gh_adapter', ROOT / 'scripts/gh_adapter.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        data = {'type': 'file', 'encoding': 'base64', 'size': len(large), 'content': base64.b64encode(large).decode()}
        with patch.object(module, 'gh', return_value=data), self.assertRaises(ValueError):
            module.gatefile('example/project', 'ci/a', HEAD)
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
env_pass = ["GH_TOKEN"]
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
