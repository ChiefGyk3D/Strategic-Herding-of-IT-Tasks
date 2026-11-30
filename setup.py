"""Build hook: copy the role, pack, prompt and template assets into the wheel as `shit/_data`.

The assets live at the repository root, where `scripts/refresh.py` generates them. A wheel has no
repository root, so the build copies them under the package; `shit/assets.py` reads them back with
`importlib.resources`. Project metadata stays in pyproject.toml.
"""

import os
import shutil

from setuptools import setup
from setuptools.command.build_py import build_py

# Repository-relative trees shipped as package data. Keep in step with shit/assets.py GROUPS.
TREES = (".claude", ".codex", ".agents", ".github/agents", "prompts", "templates")
FILES = ("manifest.json",)


class BuildPyWithAssets(build_py):
    def run(self):
        super().run()
        here = os.path.dirname(os.path.abspath(__file__))
        target = os.path.join(self.build_lib, "shit", "_data")
        for tree in TREES:
            src = os.path.join(here, *tree.split("/"))
            if not os.path.isdir(src):
                raise SystemExit(f"setup.py: missing asset tree {tree}")
            shutil.copytree(src, os.path.join(target, *tree.split("/")), dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__"))
        for name in FILES:
            os.makedirs(target, exist_ok=True)
            shutil.copy2(os.path.join(here, name), os.path.join(target, name))


setup(cmdclass={"build_py": BuildPyWithAssets})
