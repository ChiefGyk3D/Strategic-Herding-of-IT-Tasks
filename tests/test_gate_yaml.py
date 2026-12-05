# SPDX-License-Identifier: MIT
"""Tests for the bounded workflow YAML subset."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import gate_yaml


def nested(depth, leaf="end: x"):
    return "".join("  " * i + "a:\n" for i in range(depth)) + "  " * depth + leaf


# Each case targets one distinct guard, with limits overridden where needed.
CASES = [
    ("non-ascii", "a: \u2028", gate_yaml.NON_ASCII, 10000, 200000),
    ("not text", None, gate_yaml.NOT_TEXT, 10000, 200000),
    ("bytes", "a: x", gate_yaml.TOO_MANY_BYTES, 10000, 3),
    ("lines", "a: x\n", gate_yaml.TOO_MANY_LINES, 1, 200000),
    ("line length", "a: " + "x" * 998, gate_yaml.LINE_TOO_LONG, 10000, 200000),
    ("control", "a: x\t", gate_yaml.CONTROL_CHAR, 10000, 200000),
    ("nodes", "\n".join(f"k{i}: x" for i in range(2000)), gate_yaml.NODE_LIMIT, 10000, 200000),
    ("single tail", "a: 'x'z", gate_yaml.SINGLE_QUOTE_TAIL, 10000, 200000),
    ("single unclosed", "a: 'x", gate_yaml.SINGLE_QUOTE_UNCLOSED, 10000, 200000),
    ("double invalid", 'a: "x\\y"', gate_yaml.DOUBLE_QUOTE_INVALID, 10000, 200000),
    ("double tail", 'a: "x"z', gate_yaml.DOUBLE_QUOTE_TAIL, 10000, 200000),
    ("plain start", "a: &x", gate_yaml.PLAIN_FORBIDDEN_START, 10000, 200000),
    ("plain colon", "a: x: y", gate_yaml.PLAIN_COLON_SPACE, 10000, 200000),
    ("empty block", "a: |", gate_yaml.EMPTY_BLOCK_SCALAR, 10000, 200000),
    ("block indent", "a: |\n   x", gate_yaml.BLOCK_INDENT, 10000, 200000),
    ("mapping", "abc", gate_yaml.BAD_MAPPING, 10000, 200000),
    ("key", "a.b: x", gate_yaml.BAD_KEY, 10000, 200000),
    ("child indent", "a:\n   b: x", gate_yaml.CHILD_INDENT, 10000, 200000),
    ("depth", nested(13), gate_yaml.DEPTH_LIMIT, 10000, 200000),
    ("collection indent", "a: x\n  b: y", gate_yaml.COLLECTION_INDENT, 10000, 200000),
    ("document marker", "---", gate_yaml.DOC_MARKER, 10000, 200000),
    ("sequence entry", "- x\na: y", gate_yaml.SEQUENCE_ENTRY, 10000, 200000),
    ("inline depth", nested(12, "- a: x"), gate_yaml.INLINE_DEPTH_LIMIT, 10000, 200000),
    ("inline duplicate", "- a: x\n  a: y", gate_yaml.DUPLICATE_INLINE_KEY, 10000, 200000),
    ("duplicate", "a: x\na: y", gate_yaml.DUPLICATE_KEY, 10000, 200000),
    ("empty", "# comment", gate_yaml.EMPTY_DOCUMENT, 10000, 200000),
    ("root indent", " a: x", gate_yaml.ROOT_INDENT, 10000, 200000),
]


class ParserTests(unittest.TestCase):
    def test_reasons_are_unique_and_covered(self):
        self.assertEqual(len(gate_yaml.REASONS), len(set(gate_yaml.REASONS)))
        self.assertEqual(set(gate_yaml.REASONS), {row[2] for row in CASES})

    def test_refusals(self):
        for name, text, reason, lines, size in CASES:
            with self.subTest(name=name):
                with self.assertRaises(gate_yaml.ParseError) as error:
                    gate_yaml.parse(text, lines, size)
                self.assertEqual(error.exception.reason, reason)

    def test_non_ascii_variants(self):
        for text in ("name: x\u2028", "name: x\u2029", "name: x\u0085",
                     "name: x\u00a0", "\ufeffname: x", "name: x\ufeff",
                     "name: x\u200b", "name: x\u202e", "name: x\U0001f600",
                     "name: safe\u2028env:\u2028  BASH_ENV:\u2028    ci/attacker.sh"):
            with self.subTest(text=ascii(text)), self.assertRaises(gate_yaml.ParseError) as error:
                gate_yaml.parse(text, 10000, 200000)
            self.assertEqual(error.exception.reason, gate_yaml.NON_ASCII)

    def test_del(self):
        with self.assertRaises(gate_yaml.ParseError) as error:
            gate_yaml.parse("a: x\x7f", 100, 1000)
        self.assertEqual(error.exception.reason, gate_yaml.CONTROL_CHAR)

    def test_workflow(self):
        text = """# intro
name: CI # comment
on:
  push: main
  workflow_dispatch: yes
jobs:
  build:
    steps:
      - name: 'it''s fine' # comment
        run: |
          echo hello
          # shell comment

          echo done
      - name: "second"
        run: echo ok
"""
        self.assertEqual(gate_yaml.parse(text, 10000, 200000), {
            "name": "CI", "on": {"push": "main", "workflow_dispatch": "yes"},
            "jobs": {"build": {"steps": [
                {"name": "it's fine", "run": "echo hello\n# shell comment\n\necho done\n"},
                {"name": "second", "run": "echo ok"},
            ]}},
        })

    def test_chomping(self):
        for style, expected in [("|", "x\n"), ("|-", "x"), ("|+", "x\n\n\n")]:
            with self.subTest(style=style):
                self.assertEqual(gate_yaml.parse(f"a: {style}\n  x\n\n\n", 10, 100), {"a": expected})

    def test_boundaries(self):
        # Root collection has depth zero; twelve nested collections are allowed.
        result = gate_yaml.parse(nested(12), 10000, 200000)
        for _ in range(12):
            result = result["a"]
        self.assertEqual(result, {"end": "x"})
        self.assertEqual(len(gate_yaml.parse("\n".join(f"k{i}: x" for i in range(1999)), 2000, 200000)), 1999)
        self.assertEqual(gate_yaml.parse("a: x\n", 2, 5), {"a": "x"})
        self.assertEqual(gate_yaml.parse("a: " + "x" * 997, 1, 1000), {"a": "x" * 997})
