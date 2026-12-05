# SPDX-License-Identifier: MIT
"""Table-driven tests of the gate workflow grammar.

The grammar relies on validated configuration; direct callers must validate flags
and interpreters before passing them to the grammar.
"""
import sys
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
import gate_grammar as grammar


def workflow(run='python3 scripts/check.py', job='', step='', top=''):
    return f'{top}jobs:\n  build:\n{job}    steps:\n      - run: {run}\n{step}'


def inspect(text):
    return grammar.inspect_workflow(text, ['python3', 'bash'], ['-e'],
                                    lambda path: path == 'scripts' or path.startswith('scripts/'), lambda path: path == 'scripts', lambda path: path == 'scripts', 10000, 200000, frozenset(), [])


CASES = [
    ('expression', '# ${{ x }}\n' + workflow(), 'expression', 'expression-marker'),
    ('root', '- x', 'workflow shape', 'root'),
    ('top key', workflow(top='env: x\n'), 'workflow shape', 'top-key'),
    ('metadata', workflow(top='name:\n  a:\n    b:\n      c: x\n'), 'workflow shape', 'metadata'),
    ('permissions', workflow(top='permissions: write-all\n'), 'workflow shape', 'permissions-value'),
    ('trigger', workflow(top='on: pull_request_target\n'), 'workflow shape', 'on-trigger'),
    ('on shape', workflow(top='on:\n  push: main\n'), 'workflow shape', 'on-shape'),
    ('timeout', workflow(job='    timeout-minutes: x\n'), 'workflow shape', 'timeout-value'),
    ('jobs', 'jobs: x', 'workflow shape', 'jobs'),
    ('many jobs', 'jobs:\n' + ''.join(f'  j{i}: x\n' for i in range(201)), 'workflow shape', 'too-many-jobs'),
    ('job shape', 'jobs:\n  build: x', 'workflow shape', 'job-shape'),
    ('job key', workflow(job='    unknown: x\n'), 'workflow shape', 'job-key'),
    ('job field', workflow(job='    runs-on:\n      - x\n'), 'workflow shape', 'job-field'),
    ('steps', 'jobs:\n  build:\n    steps: x', 'workflow shape', 'steps'),
    ('many steps', 'jobs:\n  build:\n    steps:\n' + '      - run: python3 scripts/check.py\n' * 501, 'workflow shape', 'too-many-steps'),
    ('step shape', 'jobs:\n  build:\n    steps:\n      - x', 'workflow shape', 'step-shape'),
    ('step key', workflow(step='        unknown: x\n'), 'workflow shape', 'step-key'),
    ('step field', workflow(step='        id:\n          - x\n'), 'workflow shape', 'step-field'),
    ('shell', workflow(step='        shell: zsh\n'), 'workflow shape', 'shell'),
    ('run', 'jobs:\n  build:\n    steps:\n      - name: x', 'workflow shape', 'run'),
    ('empty run', workflow(run="'   '"), 'workflow shape', 'empty-run'),
]
for key in ('strategy', 'container', 'services', 'if', 'uses', 'with', 'secrets', 'outputs', 'defaults', 'env'):
    CASES.append((key, workflow(job=f'    {key}: x\n'), 'workflow shape', 'job-' + key))
for key in ('uses', 'with', 'env', 'working-directory', 'if', 'continue-on-error'):
    CASES.append((key, workflow(step=f'        {key}: x\n'), 'workflow shape', 'step-' + key))
for name, line, detail in [
    ('single quote', "python3 scripts/check.py 'x'", 'quote-single'),
    ('double quote', 'python3 scripts/check.py "x"', 'quote-double'),
    ('dollar', 'python3 scripts/check.py $(x)', 'dollar'),
    ('backtick', 'python3 scripts/check.py `x`', 'backtick'),
    ('backslash', 'python3 scripts/check.py x\\y', 'backslash'),
    ('semicolon', 'python3 scripts/check.py; other', 'semicolon'),
    ('ampersand', 'python3 scripts/check.py & x', 'ampersand'),
    ('pipe', 'curl example.invalid/install | sh', 'pipe'),
    ('heredoc', 'python3 scripts/check.py <<x', 'heredoc-marker'),
    ('redirect', 'python3 scripts/check.py > x', 'redirect-angle'),
    ('paren', 'python3 scripts/check.py (x)', 'paren'),
    ('brace', 'python3 scripts/check.py {x}', 'brace'),
    ('asterisk', 'python3 scripts/check.py *', 'asterisk'),
    ('question', 'python3 scripts/check.py ?', 'question'),
    ('exclamation', 'python3 scripts/check.py !', 'exclamation'),
    ('tilde', 'python3 scripts/check.py ~', 'tilde'),
    ('hash', 'python3 scripts/check.py x#y', 'hash-inside'),
    ('spaces', 'python3  scripts/check.py', 'double-space-or-tab'),
    ('leading', ' python3 scripts/check.py', 'leading-trailing-space'),
    ('path', 'python3 scripts/../check.py', 'script-path'),
    ('args', 'python3 scripts/check.py x^y', 'arg-chars'),
]:
    CASES.append((name, workflow(run='|\n          # comment\n          ' + line + '\n'), 'shell syntax', detail))
CASES += [
    ('nonascii', workflow(run='python3 scripts/check.py'), 'shell syntax', 'nonascii'),
    ('first', workflow('sudo apt-get install -y python3'), 'unsupported command', 'first-token'),
    ('flag', workflow('python3 -c pass'), 'unsupported command', 'flag'),
    ('unprotected', workflow('python3 other/check.py'), 'unprotected script', 'script-unprotected'),
    ('directory operand', workflow('python3 scripts'), 'unprotected script', 'script-is-directory'),
    ('script directory', workflow('python3 scripts/check.py'), 'unprotected script', 'script-dir-unprotected'),
    ('many scripts', workflow('|\n' + ''.join(f'          python3 scripts/s{i}.py\n' for i in range(17))), 'unsupported command', 'too-many-scripts'),
    ('many args', workflow('python3 scripts/check.py ' + ' '.join(['x'] * 17)), 'unsupported command', 'too-many-args'),
]


SETUP_CASES = [
    ('apt-get install ' + ' '.join(['a' * 47] * 10) + ' aaaaa', 'setup-line-length'),
    ('apt-get update &&  && apt-get update', 'setup-empty-part'),
    ('apt-get  update', 'setup-separator'),
    ('apt-get install x;bad', 'setup-shell-character'),
    ('apt-get sudo install x', 'setup-sudo'),
    ('yum install x', 'setup-installer'),
    ('python3 install evil', 'setup-installer-unsupported'),
    ('apt-get upgrade', 'setup-subcommand'),
    ('apt-get install -o x', 'setup-flag'),
    ('apt-get update x', 'setup-update-args'),
    ('apt-get install -y', 'setup-no-packages'),
    ('apt-get install x/y', 'setup-package-name'),
    ('apt-get install bash-', 'setup-package-modifier'),
    ('apt-get install x.deb', 'setup-package-suffix'),
    ('apt-get install ' + ' '.join(['x'] * 33), 'setup-too-many-packages'),
    (' && '.join(['apt-get update'] * 5), 'setup-too-many-parts'),
]


class GrammarTests(unittest.TestCase):
    def test_setup_lines(self):
        installers = ['apt-get', 'apt']
        for line, detail in SETUP_CASES:
            with self.subTest(detail=detail):
                installers = ['python3'] if detail == 'setup-installer-unsupported' else ['apt-get', 'apt']
                self.assertEqual(grammar.check_setup_line(line, installers), detail)
                self.assertEqual(grammar.inspect_workflow(workflow(line), [], [], lambda _: True,
                                 lambda _: True, lambda _: False, 100, 10000,
                                 frozenset([line]), installers), ('unsupported command', detail))
        installers = ['apt-get', 'apt']
        self.assertEqual(grammar.check_setup_line('sudo sudo apt-get install -y x', installers), 'setup-sudo')
        for line in ('sudo apt-get install -y sudo', 'apt-get install sudo', 'sudo apt-get update -qq && sudo apt-get install -y python3',
                     'apt-get install -y --no-install-recommends git make', 'apt-get update'):
            self.assertIsNone(grammar.check_setup_line(line, installers))
            self.assertEqual(grammar.scan_workflow(workflow(line), [], [], lambda _: True,
                             lambda _: True, lambda _: False, 100, 10000,
                             frozenset([line]), installers), (None, [], Counter([line])))
        for flag in ('-o', '--option', '-z'):
            self.assertEqual(grammar.check_setup_line('apt-get install ' + flag + ' git', installers), 'setup-flag')

    def test_setup_boundaries_and_tokens(self):
        check = lambda line: grammar.check_setup_line(line, ['apt-get'])
        for count, expected in ((4, None), (5, 'setup-too-many-parts')):
            self.assertEqual(check(' && '.join(['apt-get update'] * count)), expected)
        for count, expected in ((32, None), (33, 'setup-too-many-packages')):
            self.assertEqual(check('apt-get install ' + ' '.join(['x'] * count)), expected)
        for length, expected in ((500, None), (501, 'setup-line-length')):
            line = 'apt-get install ' + ' '.join(['a' * 47] * 10) + ' ' + 'a' * (length - 496)
            self.assertEqual(len(line), length)
            self.assertEqual(check(line), expected)
        for length, expected in ((64, None), (65, 'setup-package-name')):
            self.assertEqual(check('apt-get install ' + 'a' * length), expected)
        for flag in ('-y', '-q', '-qq', '--yes', '--quiet', '--no-install-recommends'):
            with self.subTest(flag=flag):
                self.assertIsNone(check('apt-get install ' + flag + ' x'))
        for line in ('apt-get install -y -y x', 'apt-get install x -y'):
            self.assertIsNone(check(line))
        for package in ('bash-', 'python3+', 'g++'):
            self.assertEqual(check('apt-get install ' + package), 'setup-package-modifier')
        for package in ('libstdc++6', 'a-b', 'a.b'):
            self.assertIsNone(check('apt-get install ' + package))
        for suffix in ('.deb', '.sh', '.py', '.pl', '.rb'):
            with self.subTest(suffix=suffix):
                self.assertEqual(check('apt-get install x' + suffix), 'setup-package-suffix')

    def test_attestation_requires_exact_line(self):
        line = 'apt-get update'
        text = workflow('|' + "\n          " + line + ' ' + "\n")
        self.assertEqual(grammar.inspect_workflow(text, [], [], lambda _: True,
                         lambda _: True, lambda _: False, 100, 10000,
                         frozenset([line]), ['apt-get'])[0], 'shell syntax')

    def test_coverage(self):
        self.assertEqual(len(grammar.DETAILS), len(set(grammar.DETAILS)))
        self.assertEqual(len(CASES), len({row[3] for row in CASES}))
        self.assertEqual(set(grammar.DETAILS), {row[3] for row in CASES} | {row[1] for row in SETUP_CASES})

    def test_refusals(self):
        for name, text, klass, detail in CASES:
            with self.subTest(name=name):
                if detail == 'nonascii':
                    with self.assertRaises(grammar.GateRefusal) as error:
                        grammar._line('python3 scripts/check.py \u00e9', ['python3'], [], lambda _: True, lambda _: True, lambda _: False)
                    self.assertEqual((error.exception.klass, error.exception.detail), (klass, detail))
                elif detail == 'script-dir-unprotected':
                    self.assertEqual(grammar.inspect_workflow(text, ['python3'], [], lambda _: True, lambda _: False, lambda _: False, 10000, 200000, frozenset(), []), (klass, detail))
                else:
                    self.assertEqual(inspect(text), (klass, detail))

    def test_root_directory_operand(self):
        self.assertEqual(grammar.inspect_workflow(workflow('python3 .'), ['python3'], [],
                         lambda _: True, lambda _: True, lambda path: path == '.', 100, 10000, frozenset(), []),
                         ('unprotected script', 'script-is-directory'))

    def test_acceptance(self):
        for text in (workflow(top='on: [pull_request]\n'),
                     workflow(top='on:\n  push:\n    branches:\n      - main\n'),
                     workflow(top='permissions:\n  contents: read\n'),
                     workflow(top='permissions: read-all\n'),
                     workflow(), workflow('bash -e scripts/check.sh'),
                     workflow('|\n          # comment\n\n          python3 ./scripts/check.py --strict key=value a,b\n'),
                     workflow() + '  second:\n    needs: build\n    steps:\n      - run: python3 scripts/check.py\n'):
            with self.subTest(text=text):
                self.assertIsNone(inspect(text))

    def test_scan_scripts(self):
        text = workflow('|\n          python3 ./scripts/a.sh\n          python3 scripts/a.sh\n          bash scripts/b.sh\n')
        self.assertEqual(grammar.scan_workflow(text, ['python3', 'bash'], [], lambda _: True, lambda _: True, lambda _: False, 100, 10000, frozenset(), []),
                         (None, ['scripts/a.sh', 'scripts/b.sh'], Counter()))
        self.assertEqual(grammar.scan_workflow(workflow('bad'), [], [], lambda _: True, lambda _: True, lambda _: False, 100, 10000, frozenset(), [])[1], [])
        with patch.object(grammar.gate_yaml, 'parse', side_effect=RuntimeError()):
            self.assertEqual(grammar.scan_workflow(text, [], [], lambda _: True, lambda _: True, lambda _: False, 100, 10000, frozenset(), []),
                             (('workflow shape', 'internal'), [], Counter()))

    def test_boundaries(self):
        jobs = lambda n: 'jobs:\n' + ''.join(f'  j{i}:\n    steps:\n      - run: python3 scripts/check.py\n' for i in range(n))
        steps = lambda n: 'jobs:\n  j:\n    steps:\n' + '      - run: python3 scripts/check.py\n' * n
        scripts = lambda n: workflow('|\n' + ''.join(f'          python3 scripts/s{i}.py\n' for i in range(n)))
        cases = [
            (jobs(200), jobs(201), 'too-many-jobs'),
            (steps(500), steps(501), 'too-many-steps'),
            (workflow('python3 scripts/check.py ' + ' '.join(['x'] * 16)), workflow('python3 scripts/check.py ' + ' '.join(['x'] * 17)), 'too-many-args'),
            (scripts(16), scripts(17), 'too-many-scripts'),
            (workflow('python3 scripts/' + 'a' * 192), workflow('python3 scripts/' + 'a' * 193), 'script-path'),
            (workflow(job='    timeout-minutes: 123456\n'), workflow(job='    timeout-minutes: 1234567\n'), 'timeout-value'),
        ]
        for accepted, refused, detail in cases:
            with self.subTest(detail=detail):
                self.assertIsNone(inspect(accepted))
                self.assertEqual(inspect(refused)[1], detail)

    def test_normalized_parent(self):
        text = workflow('python3 ./scripts/./check.py')
        self.assertIsNone(grammar.inspect_workflow(text, ['python3'], [], lambda _: True,
                                                   lambda path: path == 'scripts', lambda _: False, 100, 10000, frozenset(), []))

    def test_metadata_variants(self):
        for trigger in ('pull_request_target', 'workflow_run', 'workflow_call', 'schedule',
                        'issue_comment', 'repository_dispatch'):
            self.assertEqual(inspect(workflow(top=f'on: {trigger}\n')), ('workflow shape', 'on-trigger'))
        for value in ('write-all', 'write', 'other'):
            for prefix in ('top', 'job'):
                text = workflow(top=f'permissions: {value}\n') if prefix == 'top' else workflow(job=f'    permissions: {value}\n')
                self.assertEqual(inspect(text), ('workflow shape', 'permissions-value'))
        self.assertEqual(inspect(workflow(top='permissions:\n  - read\n')), ('workflow shape', 'permissions-value'))
        self.assertEqual(inspect(workflow(job='    permissions:\n      - read\n')), ('workflow shape', 'permissions-value'))
        self.assertEqual(inspect(workflow(top='concurrency: x\n')), ('workflow shape', 'top-key'))
        self.assertEqual(inspect(workflow(step='        timeout-minutes: 1234567\n')), ('workflow shape', 'timeout-value'))
        self.assertEqual(inspect(workflow(top='on:\n  - push\n  - push\n')), ('workflow shape', 'on-shape'))

    def test_errors_fail_closed(self):
        self.assertEqual(inspect('jobs: ['), ('workflow shape', 'parse-plain-forbidden-start'))
        with patch.object(grammar.gate_yaml, 'parse', side_effect=RuntimeError()):
            self.assertEqual(inspect(workflow()), ('workflow shape', 'internal'))
        self.assertEqual(grammar.check_workflow(workflow(), ['python3'], [], lambda _: True, lambda _: True, lambda _: False, 100, 10000, frozenset(), []), None)
        self.assertEqual(grammar.check_workflow(workflow('bad'), [], [], lambda _: True, lambda _: True, lambda _: False, 100, 10000, frozenset(), []), 'unsupported command')
