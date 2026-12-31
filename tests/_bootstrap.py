"""Puts the repository root on sys.path so the tests import `shit` from any working directory."""

import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def make_git_dir(git):
    """Create a minimal real repository marker (HEAD, objects/, refs/) at `git`."""
    # Keep fixtures trusted under umask 0002 without widening private modes.
    git.parent.chmod(stat.S_IMODE(git.parent.stat().st_mode) & ~0o022)
    git.mkdir(mode=0o755)
    head = git / "HEAD"
    head.write_text("ref: refs/heads/main\n")
    head.chmod(stat.S_IMODE(head.stat().st_mode) & ~0o022)
    (git / "objects").mkdir(mode=0o755)
    (git / "refs").mkdir(mode=0o755)
