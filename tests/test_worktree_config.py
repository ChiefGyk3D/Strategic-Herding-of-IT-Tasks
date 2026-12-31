"""Project settings for the standalone worktree helper."""

import unittest

import _bootstrap  # noqa: F401
from test_config import GOOD

from shit import config
from shit.errors import ContractError


class WorktreeConfigTests(unittest.TestCase):
    def test_no_implicit_root(self):
        self.assertEqual(config.parse(GOOD)["worktree"], {"mode": "0700"})

    def test_absolute_root_and_private_mode(self):
        for mode in ("", 'mode = "0700"'):
            with self.subTest(mode=mode):
                text = GOOD + '\n[worktree]\nroot = "/srv/agent trees"\n' + mode
                self.assertEqual(
                    config.parse(text)["worktree"],
                    {"root": "/srv/agent trees", "mode": "0700"},
                )

    def test_reject_invalid_settings(self):
        for setting in (
            'root = "relative"',
            'root = "/srv/../trees"',
            'root = "/srv/./trees"',
            'root = "//srv/trees"',
            'root = "/srv/trees/.."',
            'root = "/srv/trees\\nother"',
            "root = true",
            'mode = "0775"',
            'mode = "0750"',
            'mode = "700"',
            "mode = 0o700",
            "unknown = true",
        ):
            with self.subTest(setting=setting), self.assertRaises(ContractError):
                config.parse(GOOD + "\n[worktree]\n" + setting)
