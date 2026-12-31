"""Create a private agent worktree on a new branch from the main checkout's HEAD."""

import argparse
import os
import signal
import stat
import subprocess
import sys
from contextlib import closing
from pathlib import Path

from shit import config, worktree
from shit.errors import ShitError
from shit.project import Project, discover_root_identity, open_root


def _git(repo: Path, *args: str) -> int:
    # Never inherit callers' Git overrides, credentials, hooks, or shell settings.
    env = {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "",
    }
    with subprocess.Popen(
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args],
        cwd=repo,
        env=env,
        umask=0o077,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as child:
        try:
            return child.wait(timeout=60)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise


def add(agent: str, branch: str) -> Path:
    repo, identity = discover_root_identity(".")
    worktree.check_source(repo)
    with closing(Project.open(repo, identity)) as project:
        settings = (config.read_in(project) or {}).get("worktree", {})
        target = worktree.destination(repo, settings, agent, branch)
        # Reject filters, includes and permission overrides before checkout. Git
        # returns 1 for no matches. A match or a config read error stops the add.
        if (
            _git(
                repo,
                "config",
                "--no-includes",
                "--get-regexp",
                r"^(filter\.|include(if)?\.|core\.(sharedrepository|worktree)$)",
            )
            != 1
        ):
            raise ValueError("unsafe git configuration")
        worktree.create_destination(target)
        try:
            os.close(open_root(repo, identity))
            if _git(repo, "worktree", "add", "-b", branch, "--", str(target), "HEAD"):
                raise ValueError("git worktree add failed")
        except BaseException:
            # Only remove the empty reservation. Never recursively delete a checkout.
            try:
                target.rmdir()
            except OSError:
                pass
            raise
        info = target.lstat()
        worktree.check_owned(info, directory=True)
        if stat.S_IMODE(info.st_mode) != stat.S_IRWXU:
            raise ValueError("unsafe checkout permissions")
        discover_root_identity(target, ceiling=target)
        return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shit-worktree", description=__doc__)
    parser.add_argument("action", choices=["add"])
    parser.add_argument("agent")
    parser.add_argument("branch")
    args = parser.parse_args(argv)
    try:
        print(add(args.agent, args.branch))
    except (ShitError, ValueError, OSError, subprocess.SubprocessError):
        print(
            "shit-worktree: invalid settings, unsafe path or Git failure",
            file=sys.stderr,
        )
        return 2
    return 0
