# SPDX-License-Identifier: MIT
"""Table-driven tests of the gate workflow grammar."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
import gate_grammar as grammar


def workflow(run='python3 scripts/check.py', job='', step='', top=''):
    return f'{top}jobs:\n  build:\n{job}    steps:\n      - run: {run}\n{step}'


def inspect(text):
    return grammar.inspect_workflow(text, ['python3', 'bash'], ['-e'],
                                    lambda path: path.startswith('scripts/'), 10000, 200000)


CASES = [
    ('expression', '# ${{ x }}\n' + workflow(), 'expression', 'expression-marker'),
    ('root', '- x', 'workflow shape', 'root'),
    ('top key', workflow(top='env: x\n'), 'workflow shape', 'top-key'),
    ('metadata', workflow(top='name:\n  a:\n    b:\n      c: x\n'), 'workflow shape', 'metadata'),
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
    ('nonascii', 'python3 scripts/check.py é', 'nonascii'),
    ('path', 'python3 scripts/../check.py', 'script-path'),
    ('args', 'python3 scripts/check.py x^y', 'arg-chars'),
]:
    CASES.append((name, workflow(run='|\n          # comment\n          ' + line + '\n'), 'shell syntax', detail))
CASES += [
    ('quoted command', workflow(run='|\n          python3 scripts/check.py "x; other"\n'), 'shell syntax', 'quote-double'),
    ('quoted arg', workflow(run="|\n          python3 scripts/check.py 'x\n"), 'shell syntax', 'quote-single'),
    ('first', workflow('sudo apt-get install -y python3'), 'unsupported command', 'first-token'),
    ('assignment', workflow('PYTHONPATH=x python3 scripts/check.py'), 'unsupported command', 'first-token'),
    ('flag', workflow('python3 -c pass'), 'unsupported command', 'flag'),
    ('unprotected', workflow('python3 other/check.py'), 'unprotected script', 'script-unprotected'),
    ('many args', workflow('python3 scripts/check.py ' + ' '.join(['x'] * 17)), 'unsupported command', 'too-many-args'),
    ('setup option', workflow('sudo apt-get install -o option package'), 'unsupported command', 'first-token'),
    ('setup file', workflow('sudo apt-get install ./package.deb'), 'unsupported command', 'first-token'),
]


class GrammarTests(unittest.TestCase):
    def test_coverage(self):
        self.assertEqual(len(grammar.DETAILS), len(set(grammar.DETAILS)))
        self.assertEqual(set(grammar.DETAILS), {row[3] for row in CASES})

    def test_refusals(self):
        for name, text, klass, detail in CASES:
            with self.subTest(name=name):
                self.assertEqual(inspect(text), (klass, detail))

    def test_acceptance(self):
        for text in (workflow(), workflow('bash -e scripts/check.sh'),
                     workflow('|\n          # comment\n\n          python3 ./scripts/check.py --strict key=value a,b\n'),
                     workflow() + '  second:\n    needs: build\n    steps:\n      - run: python3 scripts/check.py\n'):
            with self.subTest(text=text):
                self.assertIsNone(inspect(text))

    def test_errors_fail_closed(self):
        self.assertEqual(inspect('jobs: ['), ('workflow shape', 'parse-plain-forbidden-start'))
        with patch.object(grammar.gate_yaml, 'parse', side_effect=RuntimeError()):
            self.assertEqual(inspect(workflow()), ('workflow shape', 'internal'))
        self.assertEqual(grammar.check_workflow(workflow(), ['python3'], [], lambda _: True, 100, 10000), None)
        self.assertEqual(grammar.check_workflow(workflow('bad'), [], [], lambda _: True, 100, 10000), 'unsupported command')
