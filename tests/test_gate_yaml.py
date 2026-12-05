# SPDX-License-Identifier: MIT
"""Tests for the bounded workflow YAML subset."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import gate_yaml


class ParserTests(unittest.TestCase):
    def parse(self, text, lines=10000, size=200000):
        return gate_yaml.parse(text, lines, size)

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
        self.assertEqual(self.parse(text), {"name": "CI", "on": {"push": "main", "workflow_dispatch": "yes"},
                         "jobs": {"build": {"steps": [{"name": "it's fine", "run": "echo hello\n# shell comment\n\necho done\n"},
                                                       {"name": "second", "run": "echo ok"}]}}})

    def test_chomping(self):
        for style, expected in [("|", "x\n"), ("|-", "x"), ("|+", "x\n\n\n")]:
            with self.subTest(style=style):
                self.assertEqual(self.parse(f"a: {style}\n  x\n\n\n"), {"a": expected})

    def test_refusals(self):
        cases = [
            ("a: &x value", "syntax"), ("a: *x", "syntax"), ("a: !tag x", "syntax"),
            ("<<: x", "syntax"), ("---", "syntax"), ("...", "syntax"), ("%YAML 1.2", "syntax"),
            ("? key: x", "syntax"), ("a: {x: y}", "syntax"), ("a: [x]", "syntax"),
            ("a: >\n  x", "syntax"), ("a: first\n  second", "indent"),
            ("a: 'first\n  second'", "syntax"), ("a: x\na: y", "duplicate"),
            ("a:\n  b: x\n  b: y", "duplicate"), ("a:\tx", "input"), ("a: x\r", "input"),
            ("a: x\0", "input"), ("a: \u200b", "input"), ("a: \u202e", "input"),
            ("a: " + "x" * 1001, "limit"), ("", "input"), ("# hi\n  # hi", "input"),
            ("".join("  " * i + "a:\n" for i in range(14)) + "  " * 14 + "b: x", "depth"),
            ("\n".join(f"k{i}: x" for i in range(2000)), "nodes"), ("a:\n b: x", "indent"),
            ("a: 'x", "syntax"), ('a: "x', "syntax"), ('a: "a\\b"', "syntax"),
            ("a: |", "syntax"), ("- " * 100000, "limit"),
        ]
        for char in "&*!|>%@`{}[],?":
            cases.append(("a: " + char + "x", "syntax"))
        cases.append(("a: - x", "syntax"))
        for text, reason in cases:
            with self.subTest(text=text[:80], reason=reason):
                with self.assertRaises(gate_yaml.ParseError) as error:
                    self.parse(text, size=1000000)
                self.assertEqual(error.exception.reason, reason)
                self.assertIn(reason, gate_yaml.REASONS)

    def test_external_limits(self):
        for text, lines, size in [("a: x\nb: y", 1, 100), ("a: é", 10, 4)]:
            with self.subTest(text=text):
                with self.assertRaises(gate_yaml.ParseError) as error:
                    self.parse(text, lines, size)
                self.assertEqual(error.exception.reason, "limit")
